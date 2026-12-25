use std::fmt;

#[cfg(feature = "pem")]
use pem::Pem;
#[cfg(feature = "pem")]
use pki_types::PrivateKeyDer;
#[cfg(feature = "x509-parser")]
use x509_parser::prelude::FromDer;
use yasna::{DERWriter, DERWriterSeq};

#[cfg(feature = "pem")]
use crate::error::ExternalError;
use crate::sign_algo::{PublicKeyAlgorithm, SignatureAlgorithm};
use crate::Error;
#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;

/// The key size used for RSA key generation
#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RsaKeySize {
	/// 2048 bits
	_2048,
	/// 3072 bits
	_3072,
	/// 4096 bits
	_4096,
}

pub(crate) fn sign_der(
	key: &impl SigningKey,
	f: impl FnOnce(&mut DERWriterSeq<'_>) -> Result<(), Error>,
) -> Result<Vec<u8>, Error> {
	if key.algorithm().family != key.key_algorithm().family {
		return Err(Error::SignatureAlgorithmMismatch);
	}

	yasna::try_construct_der(|writer| {
		writer.write_sequence(|writer| {
			let data = yasna::try_construct_der(|writer| writer.write_sequence(f))?;
			writer.next().write_der(&data);

			// Write signatureAlgorithm
			key.algorithm().write_alg_ident(writer.next());

			// Write signature
			let sig = key.sign(&data)?;
			let writer = writer.next();
			writer.write_bitvec_bytes(&sig, sig.len() * 8);

			Ok(())
		})
	})
}

impl<S: SigningKey + ?Sized> SigningKey for &S {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		(*self).sign(msg)
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		(*self).algorithm()
	}
}

impl<S: SigningKey + ?Sized> SigningKey for Box<S> {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		(**self).sign(msg)
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		(**self).algorithm()
	}
}

impl fmt::Debug for dyn SigningKey + Send + Sync {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("SigningKey")
			.field("alg", &self.algorithm())
			.finish()
	}
}

/// A key that can be used to sign messages
pub trait SigningKey: PublicKeyData {
	/// Signs `msg` using the selected algorithm
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error>;

	/// The algorithm of the signatures this key produces
	///
	/// It must be usable with [`PublicKeyData::key_algorithm()`], e.g. an ECDSA signature
	/// algorithm for an ECDSA key. Otherwise, signing fails with
	/// [`Error::SignatureAlgorithmMismatch`].
	fn algorithm(&self) -> &'static SignatureAlgorithm;
}

#[cfg(feature = "pem")]
impl<T> ExternalError<T> for Result<T, pem::PemError> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|e| Error::PemError(e.to_string()))
	}
}

/// A public key
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SubjectPublicKeyInfo {
	pub(crate) alg: &'static PublicKeyAlgorithm,
	pub(crate) subject_public_key: Vec<u8>,
}

impl SubjectPublicKeyInfo {
	/// Create a `SubjectPublicKey` value from a PEM-encoded SubjectPublicKeyInfo string
	#[cfg(all(feature = "x509-parser", feature = "pem"))]
	pub fn from_pem(pem_str: &str) -> Result<Self, Error> {
		Self::from_der(&pem::parse(pem_str)._err()?.into_contents())
	}

	/// Create a `SubjectPublicKey` value from DER-encoded SubjectPublicKeyInfo bytes
	#[cfg(feature = "x509-parser")]
	pub fn from_der(spki_der: &[u8]) -> Result<Self, Error> {
		let (rem, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki_der)
			.map_err(|e| Error::X509(e.to_string()))?;
		if !rem.is_empty() {
			return Err(Error::X509(
				"trailing bytes in SubjectPublicKeyInfo".to_string(),
			));
		}

		Ok(Self {
			alg: PublicKeyAlgorithm::from_alg_id(&spki.algorithm)?,
			subject_public_key: Vec::from(spki.subject_public_key.as_ref()),
		})
	}
}

impl PublicKeyData for SubjectPublicKeyInfo {
	fn der_bytes(&self) -> &[u8] {
		&self.subject_public_key
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.alg
	}
}

impl<K: PublicKeyData + ?Sized> PublicKeyData for &K {
	fn der_bytes(&self) -> &[u8] {
		(*self).der_bytes()
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		(*self).key_algorithm()
	}
}

impl<K: PublicKeyData + ?Sized> PublicKeyData for Box<K> {
	fn der_bytes(&self) -> &[u8] {
		(**self).der_bytes()
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		(**self).key_algorithm()
	}
}

/// The public key data of a key pair
pub trait PublicKeyData {
	/// The public key data in DER format
	///
	/// The key is formatted according to the X.509 SubjectPublicKeyInfo struct.
	/// See [RFC 5280 section 4.1](https://tools.ietf.org/html/rfc5280#section-4.1).
	fn subject_public_key_info(&self) -> Vec<u8> {
		yasna::construct_der(|writer| serialize_public_key_der(self, writer))
	}

	/// The public key in DER format
	fn der_bytes(&self) -> &[u8];

	/// The algorithm of the public key
	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm;
}

/// Serialize private key to PEM format
#[cfg(feature = "pem")]
pub fn serialize_private_key_pem(key: &PrivateKeyDer<'_>) -> Result<String, Error> {
	let tag = match key {
		PrivateKeyDer::Pkcs8(_) => "PRIVATE KEY",
		PrivateKeyDer::Pkcs1(_) => "RSA PRIVATE KEY",
		PrivateKeyDer::Sec1(_) => "EC PRIVATE KEY",
		_ => return Err(Error::CouldNotParseKeyPair),
	};

	let p = Pem::new(tag, key.secret_der());
	Ok(pem::encode_config(&p, ENCODE_CONFIG))
}

pub(crate) fn serialize_public_key_der(key: &(impl PublicKeyData + ?Sized), writer: DERWriter) {
	writer.write_sequence(|writer| {
		key.key_algorithm().write_alg_id(writer.next());
		let pk = key.der_bytes();
		writer.next().write_bitvec_bytes(pk, pk.len() * 8);
	})
}

#[cfg(all(test, any(feature = "aws_lc_rs", feature = "fips")))]
mod test {
	#[cfg(feature = "aws_lc_rs")]
	use aws_lc_rs::signature::{
		KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
		ML_DSA_87_SIGNING,
	};
	#[cfg(feature = "pem")]
	use pki_types::pem::PemObject;
	use pki_types::PrivateKeyDer;
	#[cfg(feature = "aws_lc_rs")]
	use pki_types::PrivatePkcs8KeyDer;

	use super::*;
	use crate::sign_algo::algo::*;
	use crate::test_provider;

	#[cfg(all(feature = "x509-parser", feature = "pem"))]
	#[test]
	fn test_subject_public_key_parsing() {
		for alg in [
			&ED25519,
			&ECDSA_P256_SHA256,
			&ECDSA_P384_SHA384,
			#[cfg(feature = "aws_lc_rs")]
			&ECDSA_P521_SHA512,
			#[cfg(feature = "aws_lc_rs")]
			&RSA_PKCS1_SHA256,
		] {
			let (kp, _) = test_provider().generate(alg, None).expect("keygen");
			let pem = pem::encode(&Pem::new("PUBLIC KEY", kp.subject_public_key_info()));
			let der = kp.subject_public_key_info();

			let pkd_pem = SubjectPublicKeyInfo::from_pem(&pem).expect("from pem");
			assert_eq!(kp.der_bytes(), pkd_pem.der_bytes());

			let pkd_der = SubjectPublicKeyInfo::from_der(&der).expect("from der");
			assert_eq!(kp.der_bytes(), pkd_der.der_bytes());

			// Several signature algorithms can share an SPKI encoding, so this recovery is
			// only unambiguous because it resolves to a key algorithm.
			assert_eq!(pkd_der.key_algorithm(), alg.key_algorithm());
			assert_eq!(pkd_der.subject_public_key_info(), der);
		}
	}

	#[test]
	fn test_algorithm() {
		let (_, der) = test_provider().generate(&ECDSA_P256_SHA256, None).unwrap();

		let key_pair = test_provider().load_private_key(&der, None).unwrap();
		assert_eq!(key_pair.algorithm(), &crate::sig_alg::ECDSA_SHA256);
		assert_eq!(key_pair.key_algorithm(), &crate::key_alg::ECDSA_P256);
	}

	#[test]
	fn test_load_with_algorithm() {
		for alg in [
			&ED25519,
			&ECDSA_P256_SHA256,
			&ECDSA_P384_SHA384,
			#[cfg(feature = "aws_lc_rs")]
			&ECDSA_P521_SHA512,
			#[cfg(feature = "aws_lc_rs")]
			&RSA_PKCS1_SHA256,
		] {
			let (key_pair, der) = test_provider().generate(alg, None).unwrap();
			let PrivateKeyDer::Pkcs8(pkcs8) = &der else {
				panic!("expected a PKCS#8 key");
			};

			let check = |kp: Box<dyn SigningKey + Send + Sync>| {
				assert_eq!(kp.der_bytes(), key_pair.der_bytes());
				assert_eq!(
					(kp.key_algorithm(), kp.algorithm()),
					(alg.key_algorithm(), alg.signature_algorithm())
				);
			};
			check(
				test_provider()
					.load_private_key(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), Some(alg))
					.unwrap(),
			);
			check(test_provider().load_private_key(&der, Some(alg)).unwrap());
			#[cfg(feature = "pem")]
			{
				let pem = serialize_private_key_pem(&der).unwrap();
				let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
				check(test_provider().load_private_key(&der, Some(alg)).unwrap());
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn test_pqdsa_keypair_roundtrip() {
		let algorithms = [
			(
				&ML_DSA_44,
				&ML_DSA_44_SIGNING,
				&aws_lc_rs::signature::ML_DSA_44,
			),
			(
				&ML_DSA_65,
				&ML_DSA_65_SIGNING,
				&aws_lc_rs::signature::ML_DSA_65,
			),
			(
				&ML_DSA_87,
				&ML_DSA_87_SIGNING,
				&aws_lc_rs::signature::ML_DSA_87,
			),
		];
		for (alg, signing_alg, verification_alg) in algorithms {
			let original = PqdsaKeyPair::generate(signing_alg).unwrap();
			let der = original.to_pkcs8v1().unwrap();
			let pkcs8 = PrivatePkcs8KeyDer::from(der.as_ref());
			let public_key = original.public_key().as_ref();
			for imported in [
				test_provider()
					.load_private_key(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), Some(alg))
					.unwrap(),
				test_provider()
					.load_private_key(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), None)
					.unwrap(),
			] {
				assert_eq!(
					(imported.key_algorithm(), imported.algorithm()),
					(alg.key_algorithm(), alg.signature_algorithm())
				);
				assert_eq!(imported.der_bytes(), public_key);

				let message = b"PKCS#8 round trip";
				let sig = imported.sign(message).unwrap();
				UnparsedPublicKey::new(verification_alg, public_key)
					.verify(message, &sig)
					.unwrap();
			}

			for (other, ..) in algorithms {
				if other != alg {
					assert!(
						test_provider()
							.load_private_key(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), Some(other))
							.is_err(),
						"{alg:?} key accepted as {other:?}"
					);
				}
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn ml_dsa_from_der_and_sign_algo() {
		for alg in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
			let (original, der) = test_provider().generate(alg, None).unwrap();
			let imported = test_provider().load_private_key(&der, Some(alg)).unwrap();
			assert_eq!(
				imported.subject_public_key_info(),
				original.subject_public_key_info()
			);
		}
	}

	#[cfg(all(feature = "aws_lc_rs", feature = "pem"))]
	#[test]
	fn ml_dsa_from_pem() {
		for alg in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
			let (original, der) = test_provider().generate(alg, None).unwrap();
			let pem = serialize_private_key_pem(&der).unwrap();
			let der = PrivateKeyDer::from_pem_slice(pem.as_bytes()).unwrap();
			for imported in [
				test_provider().load_private_key(&der, None).unwrap(),
				test_provider().load_private_key(&der, Some(alg)).unwrap(),
			] {
				assert_eq!(
					imported.subject_public_key_info(),
					original.subject_public_key_info()
				);
			}
		}
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn ml_dsa_import_rejects_incompatible_keys() {
		let (_, der) = test_provider().generate(&ML_DSA_44, None).unwrap();
		assert!(test_provider()
			.load_private_key(&der, Some(&ML_DSA_65))
			.is_err());

		for key in [
			PrivateKeyDer::Pkcs1(der.secret_der().into()),
			PrivateKeyDer::Sec1(der.secret_der().into()),
		] {
			assert!(matches!(
				test_provider().load_private_key(&key, None),
				Err(Error::CouldNotParseKeyPair)
			));
			assert!(matches!(
				test_provider().load_private_key(&key, Some(&ML_DSA_44)),
				Err(Error::CouldNotParseKeyPair)
			));
		}
	}

	#[test]
	fn test_mismatched_signature_algorithm() {
		struct Mismatched(Box<dyn SigningKey + Send + Sync>);

		impl PublicKeyData for Mismatched {
			fn der_bytes(&self) -> &[u8] {
				self.0.der_bytes()
			}

			fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
				self.0.key_algorithm()
			}
		}

		impl SigningKey for Mismatched {
			fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
				self.0.sign(msg)
			}

			fn algorithm(&self) -> &'static SignatureAlgorithm {
				&crate::sig_alg::RSA_PKCS1_SHA256
			}
		}

		let (key_pair, _) = test_provider().generate(&ECDSA_P256_SHA256, None).unwrap();
		let result =
			crate::CertificateParams::default().self_signed(&Mismatched(key_pair), test_provider());
		assert_eq!(result.unwrap_err(), Error::SignatureAlgorithmMismatch);
	}

	#[cfg(not(any(feature = "aws_lc_rs", feature = "fips")))]
	#[test]
	fn test_unsupported_algorithm() {
		assert!(matches!(
			test_provider().generate(&ECDSA_P521_SHA512, None),
			Err(Error::KeyPairAlgorithmUnavailable)
		));
	}
}
