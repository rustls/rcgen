use std::net::IpAddr;
use std::str::FromStr;

#[cfg(feature = "pem")]
use pem::Pem;
use pki_types::{CertificateDer, CertificateSigningRequestDer};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use yasna::models::ObjectIdentifier;
use yasna::Tag;

use crate::crypto::{CryptoProvider, HashAlgorithm};
use crate::csr::CertificateSigningRequest;
use crate::extension::{
	AuthorityKeyIdentifier, Extensions, NonEmptySlice, SubjectAlternativeName, SubjectKeyIdentifier,
};
use crate::key_pair::{serialize_public_key_der, sign_der, PublicKeyData};
#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;
use crate::{
	oid, write_distinguished_name, write_dt_utc_or_generalized, BasicConstraints,
	CrlDistributionPoint, CustomExtension, DistinguishedName, Error, ExtendedKeyUsagePurpose,
	GeneralName, Issuer, KeyIdMethod, KeyUsagePurpose, NameConstraints, SerialNumber, SigningKey,
};

/// An issued certificate
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
	pub(crate) der: CertificateDer<'static>,
}

impl Certificate {
	/// Get the certificate in DER encoded format.
	///
	/// [`CertificateDer`] implements `Deref<Target = [u8]>` and `AsRef<[u8]>`, so you can easily
	/// extract the DER bytes from the return value.
	pub fn der(&self) -> &CertificateDer<'static> {
		&self.der
	}

	/// Get the certificate in PEM encoded format.
	#[cfg(feature = "pem")]
	pub fn pem(&self) -> String {
		pem::encode_config(&Pem::new("CERTIFICATE", self.der().to_vec()), ENCODE_CONFIG)
	}
}

impl From<Certificate> for CertificateDer<'static> {
	fn from(cert: Certificate) -> Self {
		cert.der
	}
}

/// Parameters used for certificate generation
#[allow(missing_docs)]
#[non_exhaustive]
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct CertificateParams {
	pub not_before: OffsetDateTime,
	pub not_after: OffsetDateTime,
	pub serial_number: Option<SerialNumber>,
	pub subject_alt_names: Vec<GeneralName>,
	pub distinguished_name: DistinguishedName,
	/// Basic constraints controlling whether this certificate can act as a certificate authority (CA).
	///
	/// Use `Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained))` to allow
	/// this certificate to sign other certificates without a path length limit.
	/// `Some(BasicConstraints::EndEntity)` explicitly marks it as a non-CA certificate.
	/// The default, `None`, omits the extension.
	pub basic_constraints: Option<BasicConstraints>,
	pub key_usages: Vec<KeyUsagePurpose>,
	pub extended_key_usages: Vec<ExtendedKeyUsagePurpose>,
	pub name_constraints: Option<NameConstraints>,
	/// An optional list of certificate revocation list (CRL) distribution points as described
	/// in RFC 5280 Section 4.2.1.13[^1]. Each distribution point contains one or more URIs where
	/// an up-to-date CRL with scope including this certificate can be retrieved.
	///
	/// [^1]: <https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.13>
	pub crl_distribution_points: Vec<CrlDistributionPoint>,
	pub custom_extensions: Vec<CustomExtension>,
	/// If `true`, the 'Authority Key Identifier' extension will be added to the generated cert
	pub use_authority_key_identifier_extension: bool,
	/// Method to generate key identifiers from public keys
	///
	/// Defaults to a truncated SHA-256 digest. See [`KeyIdMethod`] for more information.
	pub key_identifier_method: KeyIdMethod,
}

impl Default for CertificateParams {
	fn default() -> Self {
		// not_before and not_after set to reasonably long dates
		let not_before = date_time_ymd(1975, 1, 1);
		let not_after = date_time_ymd(4096, 1, 1);
		let mut distinguished_name = DistinguishedName::new();
		distinguished_name.push(DnType::CommonName, "rcgen self signed cert");
		CertificateParams {
			not_before,
			not_after,
			serial_number: None,
			subject_alt_names: Vec::new(),
			distinguished_name,
			basic_constraints: None,
			key_usages: Vec::new(),
			extended_key_usages: Vec::new(),
			name_constraints: None,
			crl_distribution_points: Vec::new(),
			custom_extensions: Vec::new(),
			use_authority_key_identifier_extension: false,
			key_identifier_method: KeyIdMethod::Sha256,
		}
	}
}

impl CertificateParams {
	/// Generate certificate parameters with reasonable defaults
	pub fn new(subject_alt_names: impl Into<Vec<String>>) -> Result<Self, Error> {
		let subject_alt_names = subject_alt_names
			.into()
			.into_iter()
			.map(|s| {
				Ok(match IpAddr::from_str(&s) {
					Ok(ip) => GeneralName::IpAddress(ip),
					Err(_) => GeneralName::DnsName(s.try_into()?),
				})
			})
			.collect::<Result<Vec<_>, _>>()?;
		Ok(CertificateParams {
			subject_alt_names,
			..Default::default()
		})
	}

	/// Generate a new certificate from the given parameters, signed by the provided issuer.
	///
	/// The returned certificate will have its issuer field set to the subject of the
	/// provided `issuer`, and the authority key identifier extension will be populated using
	/// the subject public key of `issuer` (typically either a [`CertificateParams`] or
	/// [`Certificate`]). It will be signed by `issuer_key`.
	///
	/// Note that no validation of the `issuer` certificate is performed. Rcgen will not require
	/// the certificate to be a CA certificate, or have key usage extensions that allow signing.
	///
	/// The returned [`Certificate`] may be serialized using [`Certificate::der`] and
	/// [`Certificate::pem`].
	pub fn signed_by(
		&self,
		public_key: &impl PublicKeyData,
		issuer: &Issuer<'_, impl SigningKey>,
		provider: &dyn CryptoProvider,
	) -> Result<Certificate, Error> {
		Ok(Certificate {
			der: self.serialize_der_with_signer(public_key, issuer, provider)?,
		})
	}

	/// Generates a new self-signed certificate from the given parameters.
	///
	/// The returned [`Certificate`] may be serialized using [`Certificate::der`] and
	/// [`Certificate::pem`].
	pub fn self_signed(
		&self,
		signing_key: &impl SigningKey,
		provider: &dyn CryptoProvider,
	) -> Result<Certificate, Error> {
		let issuer = Issuer::from_params(self, signing_key);
		Ok(Certificate {
			der: self.serialize_der_with_signer(signing_key, &issuer, provider)?,
		})
	}

	/// Calculates a subject key identifier for the certificate subject's public key.
	/// This key identifier is used in the SubjectKeyIdentifier X.509v3 extension.
	pub fn key_identifier(
		&self,
		key: &impl PublicKeyData,
		provider: &dyn CryptoProvider,
	) -> Vec<u8> {
		self.key_identifier_method
			.derive(key.subject_public_key_info(), provider)
	}

	#[cfg(all(test, feature = "x509-parser"))]
	pub(crate) fn from_ca_cert_der(ca_cert: &CertificateDer<'_>) -> Result<Self, Error> {
		let (_remainder, x509) = x509_parser::parse_x509_certificate(ca_cert)
			.map_err(|_| Error::CouldNotParseCertificate)?;

		Ok(CertificateParams {
			basic_constraints: BasicConstraints::from_x509(&x509)?,
			subject_alt_names: GeneralName::from_x509(&x509)?,
			key_usages: KeyUsagePurpose::from_x509(&x509)?,
			extended_key_usages: ExtendedKeyUsagePurpose::from_x509(&x509)?,
			name_constraints: NameConstraints::from_x509(&x509)?,
			serial_number: Some(x509.serial.to_bytes_be().into()),
			key_identifier_method: KeyIdMethod::from_x509(&x509)?,
			distinguished_name: DistinguishedName::from_name(&x509.tbs_certificate.subject)?,
			not_before: x509.validity().not_before.to_datetime(),
			not_after: x509.validity().not_after.to_datetime(),
			..Default::default()
		})
	}

	/// Returns the X.509 extensions for a CSR extension request attribute as defined
	/// in [RFC 2985].
	///
	/// Returns an [`Error`] if the described extensions are invalid.
	///
	/// [RFC 2985]: <https://datatracker.ietf.org/doc/html/rfc2985>
	fn csr_extensions(&self) -> Result<Extensions<'_>, Error> {
		let mut exts = Extensions::default();

		exts.push_if_some(SubjectAlternativeName::from_params(self))?;
		exts.push_if_some(NonEmptySlice::new(&self.key_usages))?;
		exts.push_if_some(NonEmptySlice::new(&self.extended_key_usages))?;
		exts.push_if_some(self.basic_constraints)?;

		for custom_ext in &self.custom_extensions {
			exts.push(custom_ext)?;
		}

		Ok(exts)
	}

	/// Generate and serialize a certificate signing request (CSR).
	///
	/// The constructed CSR will contain attributes based on the certificate parameters,
	/// and include the subject public key information from `subject_key`. Additionally,
	/// the CSR will be signed using the subject key.
	///
	/// Note that subsequent invocations of `serialize_request()` will not produce the exact
	/// same output.
	pub fn serialize_request(
		&self,
		subject_key: &impl SigningKey,
	) -> Result<CertificateSigningRequest, Error> {
		self.serialize_request_with_attributes(subject_key, Vec::new())
	}

	/// Generate and serialize a certificate signing request (CSR) with custom PKCS #10 attributes.
	/// as defined in [RFC 2986].
	///
	/// The constructed CSR will contain attributes based on the certificate parameters,
	/// and include the subject public key information from `subject_key`. Additionally,
	/// the CSR will be self-signed using the subject key.
	///
	/// Note that subsequent invocations of `serialize_request_with_attributes()` will not produce the exact
	/// same output.
	///
	/// [RFC 2986]: <https://datatracker.ietf.org/doc/html/rfc2986#section-4>
	pub fn serialize_request_with_attributes(
		&self,
		subject_key: &impl SigningKey,
		attrs: Vec<Attribute>,
	) -> Result<CertificateSigningRequest, Error> {
		// No .. pattern, we use this to ensure every field is used
		#[deny(unused)]
		let Self {
			not_before,
			not_after,
			serial_number,
			subject_alt_names,
			distinguished_name,
			basic_constraints,
			key_usages,
			extended_key_usages,
			name_constraints,
			crl_distribution_points,
			custom_extensions,
			use_authority_key_identifier_extension,
			key_identifier_method,
		} = self;
		// - subject_key will be used by the caller
		// - not_before and not_after cannot be put in a CSR
		// - The extension request fields (subject_alt_names, key_usages,
		//   extended_key_usages, basic_constraints, custom_extensions) are handled by
		//   self.csr_extensions()
		// - There might be a use case for specifying the key identifier
		// in the CSR, but in the current API it can't be distinguished
		// from the defaults so this is left for a later version if
		// needed.
		let _ = (
			not_before,
			not_after,
			key_identifier_method,
			subject_alt_names,
			key_usages,
			extended_key_usages,
			basic_constraints,
			custom_extensions,
		);
		if serial_number.is_some()
			|| name_constraints.is_some()
			|| !crl_distribution_points.is_empty()
			|| *use_authority_key_identifier_extension
		{
			return Err(Error::UnsupportedInCsr);
		}

		// The extension request attribute is elided entirely when the built
		// collection is empty.
		let extension_request = self.csr_extensions()?;

		let der = sign_der(subject_key, |writer| {
			// Write version
			writer.next().write_u8(0);
			write_distinguished_name(writer.next(), distinguished_name);
			serialize_public_key_der(subject_key, writer.next());

			// According to the spec in RFC 2986, even if attributes are empty we need the empty attribute tag
			writer
				.next()
				.write_tagged_implicit(Tag::context(0), |writer| {
					// RFC 2986 specifies that attributes are a SET OF Attribute
					writer.write_set_of(|writer| {
						extension_request.write_csr_attribute(writer);

						for Attribute { oid, values } in attrs {
							writer.next().write_sequence(|writer| {
								writer.next().write_oid(&ObjectIdentifier::from_slice(oid));
								writer.next().write_der(&values);
							});
						}
					});
				});

			Ok(())
		})?;

		Ok(CertificateSigningRequest {
			der: CertificateSigningRequestDer::from(der),
		})
	}

	pub(crate) fn serialize_der_with_signer<K: PublicKeyData>(
		&self,
		pub_key: &K,
		issuer: &Issuer<'_, impl SigningKey>,
		provider: &dyn CryptoProvider,
	) -> Result<CertificateDer<'static>, Error> {
		let pub_key_spki = pub_key.subject_public_key_info();
		let extensions = self.extensions(&pub_key_spki, issuer, provider)?;
		let der = sign_der(&issuer.signing_key, |writer| {
			// Write version
			writer.next().write_tagged(Tag::context(0), |writer| {
				writer.write_u8(2);
			});
			// Write serialNumber
			if let Some(ref serial) = self.serial_number {
				writer.next().write_bigint_bytes(serial.as_ref(), true);
			} else {
				let hash = provider.hash(HashAlgorithm::Sha256, pub_key.der_bytes());
				// RFC 5280 specifies at most 20 bytes for a serial number
				let mut sl = hash.as_ref()[0..20].to_vec();
				sl[0] &= 0x7f; // MSB must be 0 to ensure encoding bignum in 20 bytes
				writer.next().write_bigint_bytes(&sl, true);
			};
			// Write signature algorithm
			issuer
				.signing_key
				.algorithm()
				.write_alg_ident(writer.next());
			// Write issuer name
			write_distinguished_name(writer.next(), issuer.distinguished_name.as_ref());
			// Write validity
			writer.next().write_sequence(|writer| {
				// Not before
				write_dt_utc_or_generalized(writer.next(), self.not_before);
				// Not after
				write_dt_utc_or_generalized(writer.next(), self.not_after);
				Ok::<(), Error>(())
			})?;
			// Write subject
			write_distinguished_name(writer.next(), &self.distinguished_name);
			// Write subjectPublicKeyInfo
			serialize_public_key_der(pub_key, writer.next());
			// Write extensions. The field is omitted entirely when the built
			// collection is empty.
			extensions.write_cert_der(writer.next());

			Ok(())
		})?;

		Ok(der.into())
	}

	/// Returns the X.509 extensions that the [`CertificateParams`] describe.
	///
	/// Returns an [`Error`] if the described extensions are invalid.
	fn extensions(
		&self,
		pub_key_spki: &[u8],
		issuer: &Issuer<'_, impl SigningKey>,
		provider: &dyn CryptoProvider,
	) -> Result<Extensions<'_>, Error> {
		let mut exts = Extensions::default();

		if self.use_authority_key_identifier_extension {
			exts.push(AuthorityKeyIdentifier::new(issuer, provider))?;
		}

		exts.push_if_some(SubjectAlternativeName::from_params(self))?;
		exts.push_if_some(NonEmptySlice::new(&self.key_usages))?;
		exts.push_if_some(NonEmptySlice::new(&self.extended_key_usages))?;
		exts.push_if_some(self.name_constraints.as_ref())?;
		exts.push_if_some(NonEmptySlice::new(&self.crl_distribution_points))?;

		// RFC 5280 §4.2.1.2 describes the SKI as a MUST for CA certificates and a
		// SHOULD for end entity certificates, so it is emitted for all certificates.
		exts.push(SubjectKeyIdentifier::new(
			&self.key_identifier_method,
			pub_key_spki,
			provider,
		))?;
		exts.push_if_some(self.basic_constraints)?;

		for custom_ext in &self.custom_extensions {
			exts.push(custom_ext)?;
		}

		Ok(exts)
	}

	/// Insert an extended key usage (EKU) into the parameters if it does not already exist
	pub fn insert_extended_key_usage(&mut self, eku: ExtendedKeyUsagePurpose) {
		if !self.extended_key_usages.contains(&eku) {
			self.extended_key_usages.push(eku);
		}
	}
}

impl AsRef<CertificateParams> for CertificateParams {
	fn as_ref(&self) -> &CertificateParams {
		self
	}
}

/// A PKCS #10 CSR attribute, as defined in [RFC 5280] and constrained
/// by [RFC 2986].
///
/// [RFC 5280]: <https://datatracker.ietf.org/doc/html/rfc5280#appendix-A.1>
/// [RFC 2986]: <https://datatracker.ietf.org/doc/html/rfc2986#section-4>
#[allow(clippy::exhaustive_structs)]
#[derive(Debug, PartialEq, Eq, Hash, Clone)]
pub struct Attribute {
	/// `AttributeType` of the `Attribute`, defined as an `OBJECT IDENTIFIER`.
	pub oid: &'static [u64],
	/// DER-encoded values of the `Attribute`, defined by [RFC 2986] as:
	///
	/// ```text
	/// SET SIZE(1..MAX) OF ATTRIBUTE.&Type({IOSet}{@type})
	/// ```
	///
	/// [RFC 2986]: https://datatracker.ietf.org/doc/html/rfc2986#section-4
	pub values: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq, Hash, Clone)]
#[non_exhaustive]
/// The attribute type of a distinguished name entry
pub enum DnType {
	/// X520countryName
	CountryName,
	/// X520LocalityName
	LocalityName,
	/// X520StateOrProvinceName
	StateOrProvinceName,
	/// X520OrganizationName
	OrganizationName,
	/// X520OrganizationalUnitName
	OrganizationalUnitName,
	/// X520CommonName
	CommonName,
	/// Custom distinguished name type
	CustomDnType(Vec<u64>),
}

impl DnType {
	pub(crate) fn to_oid(&self) -> ObjectIdentifier {
		let sl = match self {
			DnType::CountryName => oid::COUNTRY_NAME,
			DnType::LocalityName => oid::LOCALITY_NAME,
			DnType::StateOrProvinceName => oid::STATE_OR_PROVINCE_NAME,
			DnType::OrganizationName => oid::ORG_NAME,
			DnType::OrganizationalUnitName => oid::ORG_UNIT_NAME,
			DnType::CommonName => oid::COMMON_NAME,
			DnType::CustomDnType(ref oid) => oid.as_slice(),
		};
		ObjectIdentifier::from_slice(sl)
	}

	/// Generate a DnType for the provided OID
	pub fn from_oid(slice: &[u64]) -> Self {
		match slice {
			oid::COUNTRY_NAME => DnType::CountryName,
			oid::LOCALITY_NAME => DnType::LocalityName,
			oid::STATE_OR_PROVINCE_NAME => DnType::StateOrProvinceName,
			oid::ORG_NAME => DnType::OrganizationName,
			oid::ORG_UNIT_NAME => DnType::OrganizationalUnitName,
			oid::COMMON_NAME => DnType::CommonName,
			oid => DnType::CustomDnType(oid.into()),
		}
	}
}

/// Helper to obtain an `OffsetDateTime` from year, month, day values
///
/// The year, month, day values are assumed to be in UTC.
///
/// This helper function serves two purposes: first, so that you don't
/// have to import the time crate yourself in order to specify date
/// information, second so that users don't have to type unproportionately
/// long code just to generate an instance of [`OffsetDateTime`].
pub fn date_time_ymd(year: i32, month: u8, day: u8) -> OffsetDateTime {
	let month = Month::try_from(month).expect("out-of-range month");
	let primitive_dt = PrimitiveDateTime::new(
		Date::from_calendar_date(year, month, day).expect("invalid or out-of-range date"),
		Time::MIDNIGHT,
	);
	primitive_dt.assume_utc()
}

#[cfg(all(test, any(feature = "aws_lc_rs", feature = "fips")))]
mod tests {
	#[cfg(feature = "x509-parser")]
	use std::net::Ipv4Addr;

	#[cfg(feature = "x509-parser")]
	use pki_types::pem::PemObject;
	use x509_parser::oid_registry::OID_X509_EXT_BASIC_CONSTRAINTS;

	#[cfg(feature = "pem")]
	use super::*;
	#[cfg(feature = "x509-parser")]
	use crate::DnValue;
	#[cfg(feature = "x509-parser")]
	use crate::GeneralSubtree;
	use crate::{test_provider, PathLenConstraint, ECDSA_P384_SHA384};

	#[cfg(feature = "x509-parser")]
	#[test]
	fn subject_extension_presence_matches_in_certificates_and_csrs() {
		use x509_parser::extensions::ParsedExtension;
		use x509_parser::prelude::FromDer;

		let (key, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		for include_ku in [false, true] {
			for include_eku in [false, true] {
				let mut params = CertificateParams::new(vec!["example.com".into()]).unwrap();
				if include_ku {
					params.key_usages.push(KeyUsagePurpose::DigitalSignature);
				}
				if include_eku {
					params
						.extended_key_usages
						.push(ExtendedKeyUsagePurpose::ServerAuth);
				}
				let cert = params.self_signed(&key, test_provider()).unwrap();
				let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
				assert_eq!(parsed.key_usage().unwrap().is_some(), include_ku);
				assert_eq!(parsed.extended_key_usage().unwrap().is_some(), include_eku);
				assert!(parsed.subject_alternative_name().unwrap().is_some());

				let csr = params.serialize_request(&key).unwrap();
				let (_, parsed) =
					x509_parser::certification_request::X509CertificationRequest::from_der(
						csr.der(),
					)
					.unwrap();
				let extensions: Vec<_> = parsed.requested_extensions().unwrap().collect();
				// No malformed empty extension may hide behind a different parsed variant.
				assert_eq!(
					extensions.len(),
					1 + usize::from(include_ku) + usize::from(include_eku)
				);
				assert_eq!(
					extensions
						.iter()
						.any(|ext| matches!(ext, ParsedExtension::KeyUsage(_))),
					include_ku
				);
				assert_eq!(
					extensions
						.iter()
						.any(|ext| matches!(ext, ParsedExtension::ExtendedKeyUsage(_))),
					include_eku
				);
				assert!(extensions
					.iter()
					.any(|ext| matches!(ext, ParsedExtension::SubjectAlternativeName(_))));
			}
		}
	}

	#[cfg(feature = "x509-parser")]
	#[test]
	fn name_constraints_preserve_each_nonempty_subtree_list() {
		let (key, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		for include_permitted in [false, true] {
			for include_excluded in [false, true] {
				let permitted = if include_permitted {
					vec![GeneralSubtree::DnsName("example.com".into())]
				} else {
					Vec::new()
				};
				let excluded = if include_excluded {
					vec![GeneralSubtree::DnsName("blocked.example.com".into())]
				} else {
					Vec::new()
				};
				let constraints = if include_permitted || include_excluded {
					Some(NameConstraints::new(permitted, excluded).unwrap())
				} else {
					None
				};
				let params = CertificateParams {
					basic_constraints: Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained)),
					name_constraints: constraints,
					..CertificateParams::default()
				};
				let cert = params.self_signed(&key, test_provider()).unwrap();
				let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
				let constraints = parsed.name_constraints().unwrap();
				if !include_permitted && !include_excluded {
					assert!(constraints.is_none());
					continue;
				}
				let constraints = constraints.unwrap().value;
				assert_eq!(
					constraints.permitted_subtrees.as_ref().map(Vec::len),
					include_permitted.then_some(1)
				);
				assert_eq!(
					constraints.excluded_subtrees.as_ref().map(Vec::len),
					include_excluded.then_some(1)
				);
			}
		}
	}

	#[cfg(feature = "x509-parser")]
	#[test]
	fn basic_constraints_absent_for_no_ca() {
		let params = CertificateParams::default();
		let (key, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key, test_provider()).unwrap();
		let (_, parsed) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
		assert!(parsed.basic_constraints().unwrap().is_none());
		let csr = params.serialize_request(&key).unwrap();
		use x509_parser::prelude::FromDer;
		let (_, parsed) =
			x509_parser::certification_request::X509CertificationRequest::from_der(csr.der())
				.unwrap();
		assert!(parsed
			.requested_extensions()
			.into_iter()
			.flatten()
			.all(|ext| !matches!(
				ext,
				x509_parser::extensions::ParsedExtension::BasicConstraints(_)
			)));
	}

	#[test]
	fn test_with_key_usages() {
		let params = CertificateParams {
			// Set key usages
			key_usages: vec![
				KeyUsagePurpose::DigitalSignature,
				KeyUsagePurpose::KeyEncipherment,
				KeyUsagePurpose::ContentCommitment,
			],
			// This can sign things!
			basic_constraints: Some(BasicConstraints::Ca(PathLenConstraint::Constrained(0))),
			..CertificateParams::default()
		};

		// Make the cert
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// Parse it
		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

		// Check oid
		let key_usage_oid_str = "2.5.29.15";

		// Found flag
		let mut found = false;

		for ext in cert.extensions() {
			if key_usage_oid_str == ext.oid.to_id_string() {
				// should have the minimal number of octets, and no extra trailing zero bytes
				// ref. https://github.com/rustls/rcgen/issues/368
				assert_eq!(ext.value, vec![0x03, 0x02, 0x05, 0xe0]);
				if let x509_parser::extensions::ParsedExtension::KeyUsage(usage) =
					ext.parsed_extension()
				{
					assert!(usage.flags == 7);
					found = true;
				}
			}
		}

		assert!(found);
	}

	#[test]
	fn test_explicit_no_ca() {
		let params = CertificateParams {
			basic_constraints: Some(BasicConstraints::EndEntity),
			..CertificateParams::default()
		};

		// Make the cert
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// Parse it
		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

		// Check the basic constraints extension
		let mut found = false;
		for ext in cert.extensions() {
			if ext.oid == OID_X509_EXT_BASIC_CONSTRAINTS {
				// The cA flag is DEFAULT FALSE, so DER requires it to be omitted:
				// the extension value must be an empty SEQUENCE
				assert_eq!(ext.value, vec![0x30, 0x00]);
				if let x509_parser::extensions::ParsedExtension::BasicConstraints(bc) =
					ext.parsed_extension()
				{
					assert!(!bc.ca);
					found = true;
				}
			}
		}

		assert!(found);
	}

	#[test]
	fn test_end_entity_subject_key_identifier() {
		// RFC 5280 §4.2.1.2 describes the SKI as a SHOULD for end entity
		// certificates, so we expect it to be present for end entity certs too.
		let params = CertificateParams::default();
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
		let ski = cert
			.iter_extensions()
			.find_map(|ext| match ext.parsed_extension() {
				x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(ski) => {
					Some(ski.0.to_vec())
				},
				_ => None,
			})
			.unwrap();
		assert_eq!(ski, params.key_identifier(&key_pair, test_provider()));
	}

	#[test]
	fn test_with_key_usages_only() {
		// The KeyUsage extension must be present even when it is the only
		// extension requested by the params.
		let params = CertificateParams {
			key_usages: vec![
				KeyUsagePurpose::DigitalSignature,
				KeyUsagePurpose::KeyEncipherment,
			],
			..CertificateParams::default()
		};

		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
		assert!(cert.key_usage().unwrap().is_some());
	}

	#[test]
	fn test_with_crl_distribution_points_only() {
		// The CRL distribution points extension must be present even when it
		// is the only extension requested by the params.
		let params = CertificateParams {
			crl_distribution_points: vec![CrlDistributionPoint::new(vec![
				"http://crl.example.com".into(),
			])
			.unwrap()],
			..CertificateParams::default()
		};

		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();
		assert!(cert.iter_extensions().any(|ext| matches!(
			ext.parsed_extension(),
			x509_parser::extensions::ParsedExtension::CRLDistributionPoints(_)
		)));
	}

	#[test]
	fn test_with_key_usages_decipheronly_only() {
		let params = CertificateParams {
			// Set key usages
			key_usages: vec![KeyUsagePurpose::DecipherOnly],
			// This can sign things!
			basic_constraints: Some(BasicConstraints::Ca(PathLenConstraint::Constrained(0))),
			..CertificateParams::default()
		};

		// Make the cert
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// Parse it
		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

		// Check oid
		let key_usage_oid_str = "2.5.29.15";

		// Found flag
		let mut found = false;

		for ext in cert.extensions() {
			if key_usage_oid_str == ext.oid.to_id_string() {
				if let x509_parser::extensions::ParsedExtension::KeyUsage(usage) =
					ext.parsed_extension()
				{
					assert!(usage.flags == 256);
					found = true;
				}
			}
		}

		assert!(found);
	}

	#[test]
	fn test_with_extended_key_usages_any() {
		let params = CertificateParams {
			extended_key_usages: vec![ExtendedKeyUsagePurpose::Any],
			..CertificateParams::default()
		};

		// Make the cert
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// Parse it
		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

		// Ensure we found it.
		let maybe_extension = cert.extended_key_usage().unwrap();
		let extension = maybe_extension.unwrap();
		assert!(extension.value.any);
	}

	#[test]
	fn test_with_extended_key_usages_other() {
		use x509_parser::der_parser::asn1_rs::Oid;
		const OID_1: &[u64] = &[1, 2, 3, 4];
		const OID_2: &[u64] = &[1, 2, 3, 4, 5, 6];

		let params = CertificateParams {
			extended_key_usages: vec![
				ExtendedKeyUsagePurpose::Other(Vec::from(OID_1)),
				ExtendedKeyUsagePurpose::Other(Vec::from(OID_2)),
			],
			..CertificateParams::default()
		};

		// Make the cert
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// Parse it
		let (_rem, cert) = x509_parser::parse_x509_certificate(cert.der()).unwrap();

		// Ensure we found it.
		let maybe_extension = cert.extended_key_usage().unwrap();
		let extension = maybe_extension.unwrap();

		let expected_oids = vec![Oid::from(OID_1).unwrap(), Oid::from(OID_2).unwrap()];
		assert_eq!(extension.value.other, expected_oids);
	}

	#[cfg(feature = "pem")]
	mod test_pem_serialization {
		use super::*;

		#[test]
		#[cfg(windows)]
		fn test_windows_line_endings() {
			let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
			let cert = CertificateParams::default()
				.self_signed(&key_pair, test_provider())
				.unwrap();
			assert!(cert.pem().contains("\r\n"));
		}

		#[test]
		#[cfg(not(windows))]
		fn test_not_windows_line_endings() {
			let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
			let cert = CertificateParams::default()
				.self_signed(&key_pair, test_provider())
				.unwrap();
			assert!(!cert.pem().contains('\r'));
		}
	}

	#[cfg(feature = "x509-parser")]
	#[test]
	fn parse_other_name_alt_name() {
		// Create and serialize a certificate with an alternative name containing an "OtherName".
		let mut params = CertificateParams::default();
		let other_name = GeneralName::OtherName((vec![1, 2, 3, 4], "Foo".into()));
		params.subject_alt_names.push(other_name.clone());
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// We should be able to parse the certificate with x509-parser.
		assert!(x509_parser::parse_x509_certificate(cert.der()).is_ok());

		// We should be able to reconstitute params from the DER using x509-parser.
		let params_from_cert = CertificateParams::from_ca_cert_der(cert.der()).unwrap();

		// We should find the expected distinguished name in the reconstituted params.
		let expected_alt_names = &[&other_name];
		let subject_alt_names = params_from_cert
			.subject_alt_names
			.iter()
			.collect::<Vec<_>>();
		assert_eq!(subject_alt_names, expected_alt_names);
	}

	#[cfg(feature = "x509-parser")]
	#[test]
	fn parse_ia5string_subject() {
		// Create and serialize a certificate with a subject containing an IA5String email address.
		let email_address_dn_type = DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]); // id-emailAddress
		let email_address_dn_value = DnValue::Ia5String("foo@bar.com".try_into().unwrap());
		let mut params = CertificateParams::new(vec!["crabs".to_owned()]).unwrap();
		params.distinguished_name = DistinguishedName::new();
		params.distinguished_name.push(
			email_address_dn_type.clone(),
			email_address_dn_value.clone(),
		);
		let (key_pair, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
		let cert = params.self_signed(&key_pair, test_provider()).unwrap();

		// We should be able to parse the certificate with x509-parser.
		assert!(x509_parser::parse_x509_certificate(cert.der()).is_ok());

		// We should be able to reconstitute params from the DER using x509-parser.
		let params_from_cert = CertificateParams::from_ca_cert_der(cert.der()).unwrap();

		// We should find the expected distinguished name in the reconstituted params.
		let expected_names = &[(&email_address_dn_type, &email_address_dn_value)];
		let names = params_from_cert
			.distinguished_name
			.iter()
			.collect::<Vec<(_, _)>>();
		assert_eq!(names, expected_names);
	}

	#[cfg(feature = "x509-parser")]
	#[test]
	fn converts_from_ip() {
		let ip = Ipv4Addr::new(2, 4, 6, 8);
		let ip_san = GeneralName::IpAddress(IpAddr::V4(ip));

		let mut params = CertificateParams::new(vec!["crabs".to_owned()]).unwrap();
		let (ca_key, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();

		// Add the SAN we want to test the parsing for
		params.subject_alt_names.push(ip_san.clone());

		// Because we're using a function for CA certificates
		params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));

		// Serialize our cert that has our chosen san, so we can testing parsing/deserializing it.
		let cert = params.self_signed(&ca_key, test_provider()).unwrap();

		let actual = CertificateParams::from_ca_cert_der(cert.der()).unwrap();
		assert!(actual.subject_alt_names.contains(&ip_san));
	}

	#[cfg(feature = "x509-parser")]
	mod test_key_identifier_from_ca {
		use super::*;

		#[test]
		fn load_ca_and_sign_cert() {
			let ca_kp = test_provider()
				.load_private_key(
					&pki_types::PrivateKeyDer::from_pem_slice(CA_KEY_PEM.as_bytes()).unwrap(),
					None,
				)
				.unwrap();
			let ca = Issuer::from_ca_cert_pem(CA_CERT_PEM, ca_kp).unwrap();
			let ca_ski = vec![
				0x97, 0xD4, 0x76, 0xA1, 0x9B, 0x1A, 0x71, 0x35, 0x2A, 0xC7, 0xF4, 0xA1, 0x84, 0x12,
				0x56, 0x06, 0xBA, 0x5D, 0x61, 0x84,
			];

			assert_eq!(
				&KeyIdMethod::PreSpecified(ca_ski.clone()),
				ca.key_identifier_method.as_ref()
			);

			let ca_cert_der = CertificateDer::from_pem_slice(CA_CERT_PEM.as_bytes()).unwrap();
			let (_, x509_ca) = x509_parser::parse_x509_certificate(ca_cert_der.as_ref()).unwrap();
			assert_eq!(
				&ca_ski,
				&x509_ca
					.iter_extensions()
					.find_map(|ext| match ext.parsed_extension() {
						x509_parser::extensions::ParsedExtension::SubjectKeyIdentifier(key_id) => {
							Some(key_id.0.to_vec())
						},
						_ => None,
					})
					.unwrap()
			);

			let (ee_key, _) = test_provider().generate(&ECDSA_P384_SHA384, None).unwrap();
			let ee_params = CertificateParams {
				use_authority_key_identifier_extension: true,
				..CertificateParams::default()
			};
			let ee_cert = ee_params.signed_by(&ee_key, &ca, test_provider()).unwrap();

			let (_, x509_ee) = x509_parser::parse_x509_certificate(ee_cert.der()).unwrap();
			assert_eq!(
				&ca_ski,
				&x509_ee
					.iter_extensions()
					.find_map(|ext| match ext.parsed_extension() {
						x509_parser::extensions::ParsedExtension::AuthorityKeyIdentifier(aki) => {
							aki.key_identifier.as_ref().map(|ki| ki.0.to_vec())
						},
						_ => None,
					})
					.unwrap()
			);
		}
	}
}

#[cfg(all(
	test,
	unix,
	feature = "x509-parser",
	any(feature = "aws_lc_rs", feature = "fips")
))]
mod external_signer_tests {
	use openssl::hash::MessageDigest;
	use openssl::pkey::{PKey, Private};
	use openssl::rsa::Rsa;
	use openssl::sign::Signer;
	use openssl::x509::{X509VerifyResult, X509};
	use x509_parser::extensions::ParsedExtension;

	use super::*;
	use crate::{
		key_alg, sig_alg, test_provider, PublicKeyAlgorithm, SignatureAlgorithm,
		SubjectPublicKeyInfo,
	};

	#[test]
	fn issue_from_der() {
		let key = PKey::private_key_from_pem(CA_KEY_PEM.as_bytes()).unwrap();
		let signer = ExternalSigner {
			public_key: key.rsa().unwrap().public_key_to_der_pkcs1().unwrap(),
			key,
		};
		let ca = X509::from_pem(CA_CERT_PEM.as_bytes()).unwrap();
		let issuer = Issuer::from_ca_cert_der(&ca.to_der().unwrap().into(), signer).unwrap();
		let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
		let spki = SubjectPublicKeyInfo::from_der(&leaf_key.public_key_to_der().unwrap()).unwrap();
		let params = CertificateParams {
			serial_number: Some(1.into()),
			key_identifier_method: KeyIdMethod::PreSpecified(vec![1; 20]),
			use_authority_key_identifier_extension: true,
			..CertificateParams::default()
		};
		let leaf = params.signed_by(&spki, &issuer, test_provider()).unwrap();

		let (_, parsed) = x509_parser::parse_x509_certificate(leaf.der()).unwrap();
		assert!(parsed.iter_extensions().any(|ext| matches!(
			ext.parsed_extension(),
			ParsedExtension::AuthorityKeyIdentifier(aki) if aki.key_identifier.is_some()
		)));

		let leaf = X509::from_der(leaf.der()).unwrap();
		assert_eq!(ca.issued(&leaf), X509VerifyResult::OK);
		assert!(leaf.verify(&ca.public_key().unwrap()).unwrap());
		assert!(leaf.public_key().unwrap().public_eq(&leaf_key));
	}

	struct ExternalSigner {
		key: PKey<Private>,
		public_key: Vec<u8>,
	}

	impl PublicKeyData for ExternalSigner {
		fn der_bytes(&self) -> &[u8] {
			&self.public_key
		}

		fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
			&key_alg::RSA
		}
	}

	impl SigningKey for ExternalSigner {
		fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
			let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
			signer.update(msg).unwrap();
			Ok(signer.sign_to_vec().unwrap())
		}

		fn algorithm(&self) -> &'static SignatureAlgorithm {
			&sig_alg::RSA_PKCS1_SHA256
		}
	}
}

#[cfg(all(test, feature = "x509-parser"))]
pub(crate) const CA_CERT_PEM: &str = r#"-----BEGIN CERTIFICATE-----
MIIFDTCCAvWgAwIBAgIUVuDfDt/BUVfObGOHsM+L5/qPZfIwDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLZXhhbXBsZS5jb20wHhcNMjMxMjA4MTAwOTI2WhcNMjQx
MTI4MTAwOTI2WjAWMRQwEgYDVQQDDAtleGFtcGxlLmNvbTCCAiIwDQYJKoZIhvcN
AQEBBQADggIPADCCAgoCggIBAKXyZsv7Zwek9yc54IXWjCkMwU4eDMz9Uw06WETF
hZtauwDo4usCeYJa/7x8RZbGcI99s/vOMHjIdVzY6g9p5c6qS+7EUBhXARYVB74z
XUGwgVGss7lgw+0dNxhQ8F0M2smBXUP9FlJJjJpbWeU+93iynGy+PTXFtYMnOoVI
4G7YKsG5lX0zBJUNYZslEz6Kp8eRYu7FAdccU0u5bmg02a1WiXOYJeN1+AifUbRN
zNInZCqMCFgoHczb0DvKU3QX/xrcBxfr/SNJPqxlecUvsozteUoAFAUF1uTxH31q
cVmCHf9I0r6JJoGxs+XMVbH2SJLdsq/+zpjeHz6gy0z4aRMBpaUWUQ9pEENeSq15
PXCuX3yPT2BII30mL86OWO6qgms70iALak6xZ/xAT7RT22E1bOF+XJsiUM3OgGF0
TPmDcpafEMH4kwzdaC7U5hqhYk9I2lfTMEghV86kUXClExuHEQD4GZLcd1HMD/Wg
qOZO4y/t/yzBPNq01FpeilFph/tW6pxr1X7Jloz1/yIuNFK0oXTB24J/TUi+/S1B
kavOBg3eNHHDXDjESKtnV+iwo1cFt6LVCrnKhKJ6m95+c+YKQGIrcwkR91OxZ9ZT
DEzySsPDpWrteZf3K1VA0Ut41aTKu8pYwxsnVdOiBGaJkOh/lrevI6U9Eg4vVq94
hyAZAgMBAAGjUzBRMB0GA1UdDgQWBBSX1HahmxpxNSrH9KGEElYGul1hhDAfBgNV
HSMEGDAWgBSX1HahmxpxNSrH9KGEElYGul1hhDAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4ICAQAhtwt0OrHVITVOzoH3c+7SS/rGd9KGpHG4Z/N7ASs3
7A2PXFC5XbUuylky0+/nbkN6hhecj+Zwt5x5R8k4saXUZ8xkMfP8RaRxyZ3rUOIC
BZhZm1XbQzaWIQjpjyPUWDDa9P0lGsUyrEIQaLjg1J5jYPOD132bmdIuhZtzldTV
zeE/4sKdrkj6HZxe1jxAhx2IWm6W+pEAcq1Ld9SmJGOxBVRRKyGsMMw6hCdWfQHv
Z8qRIhn3FU6ZKW2jvTGJBIXoK4u454qi6DVxkFZ0OK9VwWVuDLvs2Es95TiZPTq+
KJmRHWHF/Ic78XFgxVq0tVaJAs7qoOMjDkehPG1V8eewanlpcaE6rPx0eiPq+nHE
gCf0KmKGVM8lQe63obzprkdLKL3T4UDN19K2wqscJcPKK++27OYx2hJaJKmYzF23
4WhIRzdALTs/2fbB68nVSz7kBtHvsHHS33Q57zEdQq5YeyUaTtCvJJobt70dy9vN
YolzLWoY/itEPFtbBAdnJxXlctI3bw4Mzw1d66Wt+//R45+cIe6cJdUIqMHDhsGf
U8EuffvDcTJuUzIkyzbyOI15r1TMbRt8vFR0jzagZBCG73lVacH/bYEb2j4Z1ORi
L2Fl4tgIQ5tyaTpu9gpJZvPU0VZ/j+1Jdk1c9PJ6xhCjof4nzI9YsLbI8lPtu8K/
Ng==
-----END CERTIFICATE-----"#;

#[cfg(all(
	test,
	feature = "x509-parser",
	any(feature = "aws_lc_rs", feature = "fips")
))]
const CA_KEY_PEM: &str = r#"-----BEGIN PRIVATE KEY-----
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
PITGdT9dgN88nHPCle0B1+OY+OZ5
-----END PRIVATE KEY-----"#;
