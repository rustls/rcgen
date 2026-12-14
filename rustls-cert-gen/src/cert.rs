use std::fs::File;
use std::path::Path;
use std::str::FromStr;
use std::{fmt, io};

use bpaf::Bpaf;
use pki_types::PrivateKeyDer;
use rcgen::DnValue::PrintableString;
use rcgen::{
	serialize_private_key_pem, BasicConstraints, Certificate, CertificateParams, CertifiedIssuer,
	CryptoProvider, DistinguishedName, DnType, Error, ExtendedKeyUsagePurpose, GeneralName,
	KeyUsagePurpose, PathLenConstraint, SigningKey,
};

/// Builder to configure TLS [CertificateParams] to be finalized
/// into either a [Ca] or an [EndEntity].
#[derive(Clone, Debug, Default)]
pub struct CertificateBuilder {
	params: CertificateParams,
	alg: KeyPairAlgorithm,
}

impl CertificateBuilder {
	/// Initialize `CertificateParams` with defaults
	/// # Example
	/// ```
	/// # use rustls_cert_gen::CertificateBuilder;
	/// let cert = CertificateBuilder::new();
	/// ```
	pub fn new() -> Self {
		let mut params = CertificateParams::default();
		// override default Common Name
		params.distinguished_name = DistinguishedName::new();
		Self {
			params,
			alg: KeyPairAlgorithm::default(),
		}
	}
	/// Set signature algorithm (instead of default).
	pub fn signature_algorithm(mut self, alg: KeyPairAlgorithm) -> anyhow::Result<Self> {
		self.alg = alg;
		Ok(self)
	}
	/// Set options for Ca Certificates
	/// # Example
	/// ```
	/// # use rustls_cert_gen::CertificateBuilder;
	/// let cert = CertificateBuilder::new().certificate_authority();
	/// ```
	pub fn certificate_authority(self) -> CaBuilder {
		CaBuilder::new(self.params, self.alg)
	}
	/// Set options for `EndEntity` Certificates
	pub fn end_entity(self) -> EndEntityBuilder {
		EndEntityBuilder::new(self.params, self.alg)
	}
}

/// [CertificateParams] from which an [Ca] [Certificate] can be built
#[derive(Clone, Debug)]
pub struct CaBuilder {
	params: CertificateParams,
	alg: KeyPairAlgorithm,
}

impl CaBuilder {
	/// Initialize `CaBuilder`
	pub fn new(mut params: CertificateParams, alg: KeyPairAlgorithm) -> Self {
		params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
		params.key_usages.push(KeyUsagePurpose::DigitalSignature);
		params.key_usages.push(KeyUsagePurpose::KeyCertSign);
		params.key_usages.push(KeyUsagePurpose::CrlSign);
		Self { params, alg }
	}
	/// Add CountryName to `distinguished_name`. Multiple calls will
	/// replace previous value.
	pub fn country_name(mut self, country: &str) -> Result<Self, rcgen::Error> {
		self.params
			.distinguished_name
			.push(DnType::CountryName, PrintableString(country.try_into()?));
		Ok(self)
	}
	/// Add OrganizationName to `distinguished_name`. Multiple calls will
	/// replace previous value.
	pub fn organization_name(mut self, name: &str) -> Self {
		self.params
			.distinguished_name
			.push(DnType::OrganizationName, name);
		self
	}
	/// build `Ca` Certificate.
	pub fn build(self) -> Result<Ca, rcgen::Error> {
		let (key_pair, key_der) = provider().generate(self.alg.into(), None)?;
		Ok(Ca {
			issuer: CertifiedIssuer::self_signed(self.params, key_pair, provider())?,
			key_der,
		})
	}
}

/// End-entity [Certificate]
#[derive(Debug)]
pub struct Ca {
	issuer: CertifiedIssuer<'static, Box<dyn SigningKey + Send + Sync>>,
	key_der: PrivateKeyDer<'static>,
}

impl Ca {
	/// Self-sign and serialize
	pub fn serialize_pem(&self) -> Result<PemCertifiedKey, Error> {
		Ok(PemCertifiedKey {
			cert_pem: self.issuer.pem(),
			private_key_pem: serialize_private_key_pem(&self.key_der)?,
		})
	}

	/// Return `&Certificate`
	#[allow(dead_code)]
	pub fn cert(&self) -> &Certificate {
		self.issuer.as_ref()
	}
}

/// End-entity [Certificate]
#[derive(Debug)]
pub struct EndEntity {
	cert: Certificate,
	key_der: PrivateKeyDer<'static>,
}

impl EndEntity {
	/// Sign with `signer` and serialize.
	pub fn serialize_pem(&self) -> Result<PemCertifiedKey, Error> {
		Ok(PemCertifiedKey {
			cert_pem: self.cert.pem(),
			private_key_pem: serialize_private_key_pem(&self.key_der)?,
		})
	}
}

/// [CertificateParams] from which an [EndEntity] [Certificate] can be built
#[derive(Clone, Debug)]
pub struct EndEntityBuilder {
	params: CertificateParams,
	alg: KeyPairAlgorithm,
}

impl EndEntityBuilder {
	/// Initialize `EndEntityBuilder`
	pub fn new(mut params: CertificateParams, alg: KeyPairAlgorithm) -> Self {
		params.basic_constraints = None;
		params.use_authority_key_identifier_extension = true;
		params.key_usages.push(KeyUsagePurpose::DigitalSignature);
		Self { params, alg }
	}
	/// Add CommonName to `distinguished_name`. Multiple calls will
	/// replace previous value.
	pub fn common_name(mut self, name: &str) -> Self {
		self.params
			.distinguished_name
			.push(DnType::CommonName, name);
		self
	}
	/// [`GeneralName`]s that will be recorded as
	/// `subject_alt_names`. Multiple calls will append to previous
	/// values.
	pub fn subject_alternative_names(mut self, sans: Vec<GeneralName>) -> Self {
		self.params.subject_alt_names.extend(sans);
		self
	}
	/// Add ClientAuth to `extended_key_usages` if it is not already present.
	pub fn client_auth(&mut self) -> &Self {
		let usage = ExtendedKeyUsagePurpose::ClientAuth;
		if !self.params.extended_key_usages.iter().any(|e| e == &usage) {
			self.params.extended_key_usages.push(usage);
		}
		self
	}
	/// Add ServerAuth to `extended_key_usages` if it is not already present.
	pub fn server_auth(&mut self) -> &Self {
		let usage = ExtendedKeyUsagePurpose::ServerAuth;
		if !self.params.extended_key_usages.iter().any(|e| e == &usage) {
			self.params.extended_key_usages.push(usage);
		}
		self
	}
	/// build `EndEntity` Certificate.
	pub fn build(self, issuer: &Ca) -> Result<EndEntity, rcgen::Error> {
		let (key_pair, key_der) = provider().generate(self.alg.into(), None)?;
		let cert = self
			.params
			.signed_by(&key_pair, &issuer.issuer, provider())?;
		Ok(EndEntity { cert, key_der })
	}
}

/// Supported Keypair Algorithms
#[derive(Clone, Copy, Debug, Default, Bpaf, PartialEq)]
pub enum KeyPairAlgorithm {
	Rsa,
	Ed25519,
	EcdsaP256,
	#[default]
	EcdsaP384,
	#[cfg(feature = "aws_lc_rs")]
	EcdsaP521,
	#[cfg(feature = "aws_lc_rs")]
	MlDsa44,
	#[cfg(feature = "aws_lc_rs")]
	MlDsa65,
	#[cfg(feature = "aws_lc_rs")]
	MlDsa87,
}

impl From<KeyPairAlgorithm> for &'static rcgen::KeyPairAlgorithm {
	fn from(alg: KeyPairAlgorithm) -> Self {
		match alg {
			KeyPairAlgorithm::Rsa => &rcgen::RSA_PKCS1_SHA256,
			KeyPairAlgorithm::Ed25519 => &rcgen::ED25519,
			KeyPairAlgorithm::EcdsaP256 => &rcgen::ECDSA_P256_SHA256,
			KeyPairAlgorithm::EcdsaP384 => &rcgen::ECDSA_P384_SHA384,
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::EcdsaP521 => &rcgen::ECDSA_P521_SHA512,
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa44 => &rcgen::ML_DSA_44,
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa65 => &rcgen::ML_DSA_65,
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa87 => &rcgen::ML_DSA_87,
		}
	}
}

impl fmt::Display for KeyPairAlgorithm {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			KeyPairAlgorithm::Rsa => write!(f, "rsa"),
			KeyPairAlgorithm::Ed25519 => write!(f, "ed25519"),
			KeyPairAlgorithm::EcdsaP256 => write!(f, "ecdsa-p256"),
			KeyPairAlgorithm::EcdsaP384 => write!(f, "ecdsa-p384"),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::EcdsaP521 => write!(f, "ecdsa-p521"),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa44 => write!(f, "ml-dsa-44"),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa65 => write!(f, "ml-dsa-65"),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairAlgorithm::MlDsa87 => write!(f, "ml-dsa-87"),
		}
	}
}

impl FromStr for KeyPairAlgorithm {
	type Err = anyhow::Error;

	fn from_str(s: &str) -> Result<Self, Self::Err> {
		match s {
			"rsa" => Ok(Self::Rsa),
			"ed25519" => Ok(Self::Ed25519),
			"ecdsa-p256" => Ok(Self::EcdsaP256),
			"ecdsa-p384" => Ok(Self::EcdsaP384),
			#[cfg(feature = "aws_lc_rs")]
			"ecdsa-p521" => Ok(Self::EcdsaP521),
			#[cfg(feature = "aws_lc_rs")]
			"ml-dsa-44" => Ok(Self::MlDsa44),
			#[cfg(feature = "aws_lc_rs")]
			"ml-dsa-65" => Ok(Self::MlDsa65),
			#[cfg(feature = "aws_lc_rs")]
			"ml-dsa-87" => Ok(Self::MlDsa87),
			_ => Err(anyhow::anyhow!("unknown key algorithm: {s}")),
		}
	}
}

#[derive(Debug, Clone)]
/// PEM serialized Certificate and PEM serialized corresponding private key
pub struct PemCertifiedKey {
	pub cert_pem: String,
	pub private_key_pem: String,
}

impl PemCertifiedKey {
	pub fn write(&self, dir: &Path, name: &str) -> Result<(), io::Error> {
		use std::io::Write;
		std::fs::create_dir_all(dir)?;

		let key_path = dir.join(format!("{name}.key.pem"));
		let mut key_out = File::create(key_path)?;
		write!(key_out, "{}", self.private_key_pem)?;

		let cert_path = dir.join(format!("{name}.pem"));
		let mut cert_out = File::create(cert_path)?;
		write!(cert_out, "{}", self.cert_pem)?;

		Ok(())
	}
}

fn provider() -> &'static dyn CryptoProvider {
	rcgen::crypto::aws_lc_rs::default_provider()
}

#[cfg(test)]
mod tests {
	use x509_parser::prelude::{FromDer, X509Certificate};

	use super::*;

	#[test]
	fn test_write_files() -> anyhow::Result<()> {
		use assert_fs::prelude::*;
		let temp = assert_fs::TempDir::new()?;
		let dir = temp.path();
		let entity_cert = temp.child("cert.pem");
		let entity_key = temp.child("cert.key.pem");

		let pck = PemCertifiedKey {
			cert_pem: "x".into(),
			private_key_pem: "y".into(),
		};

		pck.write(dir, "cert")?;

		// assert contents of created files
		entity_cert.assert("x");
		entity_key.assert("y");

		Ok(())
	}
	#[test]
	fn init_ca() {
		let cert = CertificateBuilder::new().certificate_authority();
		assert_eq!(
			cert.params.basic_constraints,
			Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained))
		)
	}
	#[test]
	fn with_sig_algo_default() -> anyhow::Result<()> {
		let end_entity = CertificateBuilder::new().end_entity();

		assert_eq!(end_entity.alg, KeyPairAlgorithm::EcdsaP384);
		Ok(())
	}
	#[test]
	fn serialize_end_entity_default_sig() -> anyhow::Result<()> {
		let ca = CertificateBuilder::new().certificate_authority().build()?;
		let end_entity = CertificateBuilder::new()
			.end_entity()
			.build(&ca)?
			.serialize_pem()?;

		let der = pem::parse(end_entity.cert_pem)?;
		let (_, cert) = X509Certificate::from_der(der.contents())?;

		let issuer_der = pem::parse(ca.serialize_pem()?.cert_pem)?;
		let (_, issuer) = X509Certificate::from_der(issuer_der.contents())?;

		assert!(!cert.is_ca());
		check_signature(&cert, &issuer);

		Ok(())
	}
	#[test]
	fn serialize_end_entity_ecdsa_p256_sha256_sig() -> anyhow::Result<()> {
		let ca = CertificateBuilder::new().certificate_authority().build()?;
		let end_entity = CertificateBuilder::new()
			.signature_algorithm(KeyPairAlgorithm::EcdsaP256)?
			.end_entity()
			.build(&ca)?
			.serialize_pem()?;

		let der = pem::parse(end_entity.cert_pem)?;
		let (_, cert) = X509Certificate::from_der(der.contents())?;

		let issuer_der = pem::parse(ca.serialize_pem()?.cert_pem)?;
		let (_, issuer) = X509Certificate::from_der(issuer_der.contents())?;

		check_signature(&cert, &issuer);
		Ok(())
	}

	#[test]
	#[cfg(feature = "aws_lc_rs")]
	fn serialize_end_entity_ecdsa_p521_sha512_sig() -> anyhow::Result<()> {
		let ca = CertificateBuilder::new().certificate_authority().build()?;
		let end_entity = CertificateBuilder::new()
			.signature_algorithm(KeyPairAlgorithm::EcdsaP521)?
			.end_entity()
			.build(&ca)?
			.serialize_pem()?;

		let der = pem::parse(end_entity.cert_pem)?;
		let (_, cert) = X509Certificate::from_der(der.contents())?;

		let issuer_der = pem::parse(ca.serialize_pem()?.cert_pem)?;
		let (_, issuer) = X509Certificate::from_der(issuer_der.contents())?;

		check_signature(&cert, &issuer);
		Ok(())
	}

	#[test]
	fn serialize_end_entity_ed25519_sig() -> anyhow::Result<()> {
		let ca = CertificateBuilder::new().certificate_authority().build()?;
		let end_entity = CertificateBuilder::new()
			.signature_algorithm(KeyPairAlgorithm::Ed25519)?
			.end_entity()
			.build(&ca)?
			.serialize_pem()?;

		let der = pem::parse(end_entity.cert_pem)?;
		let (_, cert) = X509Certificate::from_der(der.contents())?;

		let issuer_der = pem::parse(ca.serialize_pem()?.cert_pem)?;
		let (_, issuer) = X509Certificate::from_der(issuer_der.contents())?;

		check_signature(&cert, &issuer);
		Ok(())
	}

	fn check_signature(cert: &X509Certificate<'_>, issuer: &X509Certificate<'_>) {
		let verified = cert.verify_signature(Some(issuer.public_key())).is_ok();
		assert!(verified);
	}

	#[test]
	fn init_end_endity() {
		let params = CertificateParams::default();
		let cert = EndEntityBuilder::new(params, KeyPairAlgorithm::default());
		assert_eq!(cert.params.basic_constraints, None)
	}
	#[test]
	fn client_auth_end_entity() {
		let _ca = CertificateBuilder::new()
			.certificate_authority()
			.build()
			.unwrap();
		let params = CertificateParams::default();
		let mut cert = EndEntityBuilder::new(params, KeyPairAlgorithm::default());
		assert_eq!(cert.params.basic_constraints, None);
		assert_eq!(
			cert.client_auth().params.extended_key_usages,
			vec![ExtendedKeyUsagePurpose::ClientAuth]
		);
	}
	#[test]
	fn server_auth_end_entity() {
		let _ca = CertificateBuilder::new()
			.certificate_authority()
			.build()
			.unwrap();
		let params = CertificateParams::default();
		let mut cert = EndEntityBuilder::new(params, KeyPairAlgorithm::default());
		assert_eq!(cert.params.basic_constraints, None);
		assert_eq!(
			cert.server_auth().params.extended_key_usages,
			vec![ExtendedKeyUsagePurpose::ServerAuth]
		);
	}
	#[test]
	fn sans_end_entity() {
		let _ca = CertificateBuilder::new()
			.certificate_authority()
			.build()
			.unwrap();
		let name = "unexpected.oomyoo.xyz";
		let names = vec![GeneralName::DnsName(name.try_into().unwrap())];
		let params = CertificateParams::default();
		let cert = EndEntityBuilder::new(params, KeyPairAlgorithm::default())
			.subject_alternative_names(names);
		assert_eq!(
			cert.params.subject_alt_names,
			vec![rcgen::GeneralName::DnsName(name.try_into().unwrap())]
		);
	}
	#[test]
	fn sans_end_entity_empty() {
		let _ca = CertificateBuilder::new()
			.certificate_authority()
			.build()
			.unwrap();
		let names = vec![];
		let params = CertificateParams::default();
		let cert = EndEntityBuilder::new(params, KeyPairAlgorithm::default())
			.subject_alternative_names(names);
		assert_eq!(cert.params.subject_alt_names, vec![]);
	}

	#[test]
	fn key_pair_algorithm_to_keypair() -> anyhow::Result<()> {
		let (keypair, _) = provider().generate(KeyPairAlgorithm::Ed25519.into(), None)?;
		assert_eq!(
			(keypair.key_algorithm(), keypair.algorithm()),
			(
				rcgen::ED25519.key_algorithm(),
				rcgen::ED25519.signature_algorithm()
			)
		);

		let (keypair, _) = provider().generate(KeyPairAlgorithm::EcdsaP256.into(), None)?;
		assert_eq!(
			(keypair.key_algorithm(), keypair.algorithm()),
			(
				rcgen::ECDSA_P256_SHA256.key_algorithm(),
				rcgen::ECDSA_P256_SHA256.signature_algorithm()
			)
		);

		let (keypair, _) = provider().generate(KeyPairAlgorithm::EcdsaP384.into(), None)?;
		assert_eq!(
			(keypair.key_algorithm(), keypair.algorithm()),
			(
				rcgen::ECDSA_P384_SHA384.key_algorithm(),
				rcgen::ECDSA_P384_SHA384.signature_algorithm()
			)
		);

		#[cfg(feature = "aws_lc_rs")]
		{
			let (keypair, _) = provider().generate(KeyPairAlgorithm::EcdsaP521.into(), None)?;
			assert_eq!(
				(keypair.key_algorithm(), keypair.algorithm()),
				(
					rcgen::ECDSA_P521_SHA512.key_algorithm(),
					rcgen::ECDSA_P521_SHA512.signature_algorithm()
				)
			);
		}

		Ok(())
	}
}
