use std::fmt;

#[cfg(feature = "pem")]
use pem::Pem;
use pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
#[cfg(feature = "x509-parser")]
use x509_parser::prelude::FromDer;
use yasna::{DERWriter, DERWriterSeq};

use crate::crypto::CryptoProvider;
#[cfg(feature = "pem")]
use crate::error::ExternalError;
use crate::sign_algo::algo::*;
use crate::sign_algo::{KeyPairAlgorithm, PublicKeyAlgorithm, SignatureAlgorithm};
use crate::Error;
#[cfg(feature = "pem")]
use crate::ENCODE_CONFIG;

/// A key pair used to sign certificates and CSRs
///
/// The cryptographic implementation is supplied by the selected [`CryptoProvider`].
pub struct KeyPair {
	pub(crate) signing_key: Box<dyn SigningKey + Send + Sync>,
}

impl fmt::Debug for KeyPair {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.debug_struct("KeyPair")
			.field("alg", &self.algorithm())
			.finish()
	}
}

impl KeyPair {
	/// Construct a key pair from a provider-specific signing key.
	///
	/// This constructor is intended for implementations of [`CryptoProvider`].
	pub fn from_signing_key(signing_key: Box<dyn SigningKey + Send + Sync>) -> Self {
		Self { signing_key }
	}

	/// Generate a new random [`ECDSA_P384_SHA384`] key pair using `provider`.
	pub fn generate(
		provider: &dyn CryptoProvider,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		Self::generate_for(&ECDSA_P384_SHA384, provider)
	}

	/// Generate a new random key pair for the specified key pair algorithm
	///
	/// Use [`Self::generate`] to generate a key pair with the default algorithm.
	/// If passed an RSA algorithm, it depends on the provider whether we return
	/// a generated key or an error for key generation being unavailable.
	/// Currently, the built-in `aws-lc-rs` provider supports RSA key generation while the
	/// built-in `ring` provider does not.
	pub fn generate_for(
		alg: &'static KeyPairAlgorithm,
		provider: &dyn CryptoProvider,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		provider.generate(alg, None)
	}

	/// Generates a new random RSA key pair for the specified key size
	///
	/// If passed an algorithm that is not RSA, it will return
	/// [`Error::KeyGenerationUnavailable`].
	///
	/// It depends on the selected provider whether RSA key generation is available.
	pub fn generate_rsa_for(
		alg: &'static KeyPairAlgorithm,
		key_size: RsaKeySize,
		provider: &dyn CryptoProvider,
	) -> Result<(Self, PrivateKeyDer<'static>), Error> {
		provider.generate(alg, Some(key_size))
	}

	/// Parses a PEM-encoded private key and determines its key pair algorithm.
	///
	/// The accepted private-key encodings depend on the selected provider.
	///
	/// The built-in providers accept PKCS#8 "PRIVATE KEY" blocks. The built-in `aws_lc_rs`
	/// provider recognizes ML-DSA keys in that format and also accepts PKCS#1 "RSA PRIVATE KEY"
	/// and SEC1 "EC PRIVATE KEY" blocks.
	#[cfg(feature = "pem")]
	pub fn from_pem(pem_str: &str, provider: &dyn CryptoProvider) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		let private_key: &[_] = private_key.contents();
		Self::from_der(
			&PrivateKeyDer::try_from(private_key).map_err(|_| Error::CouldNotParseKeyPair)?,
			provider,
		)
	}

	/// Obtains a key pair from a PKCS#8 PEM block using the specified [`KeyPairAlgorithm`].
	///
	/// The PEM block is labeled "PRIVATE KEY". Its contents are parsed by
	/// [`Self::from_pkcs8_der_and_sign_algo`].
	#[cfg(feature = "pem")]
	pub fn from_pkcs8_pem_and_sign_algo(
		pem_str: &str,
		alg: &'static KeyPairAlgorithm,
		provider: &dyn CryptoProvider,
	) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		let private_key_der: &[_] = private_key.contents();
		Self::from_pkcs8_der_and_sign_algo(
			&PrivatePkcs8KeyDer::from(private_key_der),
			alg,
			provider,
		)
	}

	/// Obtains the key pair from a DER formatted key using the specified [`KeyPairAlgorithm`]
	///
	/// Use [`from_der`](Self::from_der) when the provider should determine the appropriate
	/// [`KeyPairAlgorithm`]. Use this function when multiple key pair algorithms fit the same
	/// key and you need to select one precisely.
	///
	/// [`rustls_pemfile::private_key()`] is often used to obtain a [`PrivateKeyDer`] from PEM
	/// input. If the obtained [`PrivateKeyDer`] is a `Pkcs8` variant, you can use its contents
	/// as input for this function. Alternatively, if you already have a byte slice containing DER,
	/// it can trivially be converted into [`PrivatePkcs8KeyDer`] using the [`Into`] trait.
	///
	/// [`rustls_pemfile::private_key()`]: https://docs.rs/rustls-pemfile/latest/rustls_pemfile/fn.private_key.html
	/// [`PrivateKeyDer`]: https://docs.rs/rustls-pki-types/latest/rustls_pki_types/enum.PrivateKeyDer.html
	pub fn from_pkcs8_der_and_sign_algo(
		pkcs8: &PrivatePkcs8KeyDer<'_>,
		alg: &'static KeyPairAlgorithm,
		provider: &dyn CryptoProvider,
	) -> Result<Self, Error> {
		provider.load_private_key(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), Some(alg))
	}

	/// Obtains the key pair from a PEM formatted key
	/// using the specified [`KeyPairAlgorithm`]
	///
	/// The accepted private-key encodings depend on the selected provider.
	///
	/// The built-in providers accept PKCS#8 "PRIVATE KEY" blocks. The built-in `aws_lc_rs`
	/// provider supports ML-DSA keys in that format. It also accepts "RSA PRIVATE KEY" and
	/// "EC PRIVATE KEY" blocks. See [`Self::from_der_and_sign_algo`].
	#[cfg(feature = "pem")]
	pub fn from_pem_and_sign_algo(
		pem_str: &str,
		alg: &'static KeyPairAlgorithm,
		provider: &dyn CryptoProvider,
	) -> Result<Self, Error> {
		let private_key = pem::parse(pem_str)._err()?;
		let private_key: &[_] = private_key.contents();
		Self::from_der_and_sign_algo(
			&PrivateKeyDer::try_from(private_key).map_err(|_| Error::CouldNotParseKeyPair)?,
			alg,
			provider,
		)
	}

	/// Obtains the key pair from a DER formatted key
	/// using the specified [`KeyPairAlgorithm`]
	///
	/// The accepted [`PrivateKeyDer`] variants depend on the selected provider. The built-in
	/// `ring` provider only supports [`PrivateKeyDer::Pkcs8`], while the built-in `aws_lc_rs`
	/// provider supports PKCS#8 (including ML-DSA keys), PKCS#1, and SEC1 keys.
	///
	/// Use [`from_der`](Self::from_der) when the provider should determine the appropriate
	/// [`KeyPairAlgorithm`]. Use this function when multiple key pair algorithms fit the same
	/// key and you need to select one precisely.
	///
	/// You can use [`rustls_pemfile::private_key`] to get the `key` input. If
	/// you already have a byte slice, just calling `try_into()` will convert it to a [`PrivateKeyDer`].
	///
	/// [`rustls_pemfile::private_key`]: https://docs.rs/rustls-pemfile/latest/rustls_pemfile/fn.private_key.html
	pub fn from_der_and_sign_algo(
		key: &PrivateKeyDer<'_>,
		alg: &'static KeyPairAlgorithm,
		provider: &dyn CryptoProvider,
	) -> Result<Self, Error> {
		provider.load_private_key(key, Some(alg))
	}

	/// Obtains the key pair from a DER formatted key using `provider`.
	///
	/// The provider determines the correct [`KeyPairAlgorithm`] for the key.
	pub fn from_der(key: &PrivateKeyDer<'_>, provider: &dyn CryptoProvider) -> Result<Self, Error> {
		provider.load_private_key(key, None)
	}

	/// Get the raw public key of this key pair
	///
	/// The returned bytes are the contents of the X.509 SubjectPublicKeyInfo
	/// `subjectPublicKey` BIT STRING, matching [`PublicKeyData::der_bytes`]. This is also the
	/// public-key format passed to
	/// [`CryptoProvider::verify`].
	pub fn public_key_raw(&self) -> &[u8] {
		self.der_bytes()
	}

	/// Check if this key pair can be used with the given key pair algorithm
	pub fn is_compatible(&self, alg: &KeyPairAlgorithm) -> bool {
		self.key_algorithm() == alg.key_algorithm() && self.algorithm() == alg.signature_algorithm()
	}

	/// Returns (possibly multiple) compatible [`KeyPairAlgorithm`]'s
	/// that the key can be used with
	pub fn compatible_algs(&self) -> impl Iterator<Item = &'static KeyPairAlgorithm> + '_ {
		KeyPairAlgorithm::ALGORITHMS
			.iter()
			.copied()
			.filter(|alg| self.is_compatible(alg))
	}

	/// Return the key pair's public key in PEM format
	///
	/// The returned string can be interpreted with `openssl pkey --inform PEM -pubout -pubin -text`
	#[cfg(feature = "pem")]
	pub fn public_key_pem(&self) -> String {
		let contents = self.subject_public_key_info();
		let p = Pem::new("PUBLIC KEY", contents);
		pem::encode_config(&p, ENCODE_CONFIG)
	}
}

impl SigningKey for KeyPair {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		self.signing_key.sign(msg)
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		self.signing_key.algorithm()
	}
}

impl PublicKeyData for KeyPair {
	fn der_bytes(&self) -> &[u8] {
		self.signing_key.der_bytes()
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.signing_key.key_algorithm()
	}
}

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

#[cfg(all(test, any(feature = "ring", feature = "aws_lc_rs", feature = "fips")))]
mod test {
	#[cfg(feature = "aws_lc_rs")]
	use aws_lc_rs::signature::{
		KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
		ML_DSA_87_SIGNING,
	};

	use super::*;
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
			let (kp, _) = KeyPair::generate_for(alg, test_provider()).expect("keygen");
			let pem = kp.public_key_pem();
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
		let (_, der) = KeyPair::generate_for(&ECDSA_P256_SHA256, test_provider()).unwrap();

		let key_pair = KeyPair::from_der(&der, test_provider()).unwrap();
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
			let (key_pair, der) = KeyPair::generate_for(alg, test_provider()).unwrap();
			let PrivateKeyDer::Pkcs8(pkcs8) = &der else {
				panic!("expected a PKCS#8 key");
			};

			let check = |kp: KeyPair| {
				assert_eq!(kp.der_bytes(), key_pair.der_bytes());
				assert!(kp.compatible_algs().eq([alg]));
			};
			check(KeyPair::from_pkcs8_der_and_sign_algo(pkcs8, alg, test_provider()).unwrap());
			check(KeyPair::from_der_and_sign_algo(&der, alg, test_provider()).unwrap());
			#[cfg(feature = "pem")]
			{
				let pem = serialize_private_key_pem(&der).unwrap();
				check(KeyPair::from_pkcs8_pem_and_sign_algo(&pem, alg, test_provider()).unwrap());
				check(KeyPair::from_pem_and_sign_algo(&pem, alg, test_provider()).unwrap());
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
				KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, alg, test_provider()).unwrap(),
				KeyPair::from_der(&PrivateKeyDer::Pkcs8(pkcs8.clone_key()), test_provider())
					.unwrap(),
			] {
				assert!(imported.is_compatible(alg));
				assert_eq!(imported.public_key_raw(), public_key);

				let message = b"PKCS#8 round trip";
				let sig = imported.sign(message).unwrap();
				UnparsedPublicKey::new(verification_alg, public_key)
					.verify(message, &sig)
					.unwrap();
			}

			for (other, ..) in algorithms {
				if other != alg {
					assert!(
						KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, other, test_provider())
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
			let (original, der) = KeyPair::generate_for(alg, test_provider()).unwrap();
			let imported = KeyPair::from_der_and_sign_algo(&der, alg, test_provider()).unwrap();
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
			let (original, der) = KeyPair::generate_for(alg, test_provider()).unwrap();
			let pem = serialize_private_key_pem(&der).unwrap();
			for imported in [
				KeyPair::from_pem(&pem, test_provider()).unwrap(),
				KeyPair::from_pem_and_sign_algo(&pem, alg, test_provider()).unwrap(),
				KeyPair::from_pkcs8_pem_and_sign_algo(&pem, alg, test_provider()).unwrap(),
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
		let (_, der) = KeyPair::generate_for(&ML_DSA_44, test_provider()).unwrap();
		assert!(KeyPair::from_der_and_sign_algo(&der, &ML_DSA_65, test_provider()).is_err());

		for key in [
			PrivateKeyDer::Pkcs1(der.secret_der().into()),
			PrivateKeyDer::Sec1(der.secret_der().into()),
		] {
			assert!(matches!(
				KeyPair::from_der(&key, test_provider()),
				Err(Error::CouldNotParseKeyPair)
			));
			assert!(matches!(
				KeyPair::from_der_and_sign_algo(&key, &ML_DSA_44, test_provider()),
				Err(Error::CouldNotParseKeyPair)
			));
		}
	}

	#[test]
	fn test_mismatched_signature_algorithm() {
		struct Mismatched(KeyPair);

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

		let (key_pair, _) = KeyPair::generate_for(&ECDSA_P256_SHA256, test_provider()).unwrap();
		let result =
			crate::CertificateParams::default().self_signed(&Mismatched(key_pair), test_provider());
		assert_eq!(result.unwrap_err(), Error::SignatureAlgorithmMismatch);
	}

	#[cfg(not(any(feature = "aws_lc_rs", feature = "fips")))]
	#[test]
	fn test_unsupported_algorithm() {
		assert!(matches!(
			KeyPair::generate_for(&ECDSA_P521_SHA512, test_provider()),
			Err(Error::KeyPairAlgorithmUnavailable)
		));
	}
}
