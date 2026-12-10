//! The built-in AWS-LC cryptography provider.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
	self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, EdDSAParameters, KeyPair as _,
	RsaEncoding, RsaKeyPair, VerificationAlgorithm,
};
#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::signature::{
	PqdsaKeyPair, PqdsaSigningAlgorithm, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
};
use aws_lc_rs::{digest, error as ring_error};
use pki_types::PrivateKeyDer;

use super::{CryptoProvider, HashAlgorithm, HashOutput};
use crate::error::ExternalError;
use crate::sign_algo::algo::*;
use crate::{
	key_alg, sig_alg, Error, KeyPair, KeyPairAlgorithm, PublicKeyAlgorithm, PublicKeyData,
	RsaKeySize, SignatureAlgorithm, SigningKey,
};

/// Return rcgen's built-in AWS-LC provider.
pub fn default_provider() -> &'static dyn CryptoProvider {
	&AwsLcProvider
}

#[derive(Debug)]
struct AwsLcProvider;

impl CryptoProvider for AwsLcProvider {
	fn verify(
		&self,
		message: &[u8],
		signature_bytes: &[u8],
		public_key: &dyn PublicKeyData,
		algorithm: &'static SignatureAlgorithm,
	) -> Result<(), Error> {
		let key = public_key.key_algorithm();
		#[cfg(feature = "aws_lc_rs")]
		{
			let pqdsa_algorithm = [
				(
					&key_alg::ML_DSA_44,
					&sig_alg::ML_DSA_44,
					&signature::ML_DSA_44,
				),
				(
					&key_alg::ML_DSA_65,
					&sig_alg::ML_DSA_65,
					&signature::ML_DSA_65,
				),
				(
					&key_alg::ML_DSA_87,
					&sig_alg::ML_DSA_87,
					&signature::ML_DSA_87,
				),
			]
			.into_iter()
			.find_map(|(k, s, verification)| (k == key && s == algorithm).then_some(verification));
			if let Some(pqdsa_algorithm) = pqdsa_algorithm {
				return pqdsa_algorithm
					.verify_sig(public_key.der_bytes(), message, signature_bytes)
					.map_err(|_| Error::SignatureVerificationFailed);
			}
		}

		let verification_algorithms: [(_, _, &'static dyn VerificationAlgorithm); 11] = [
			(
				&key_alg::ECDSA_P256,
				&sig_alg::ECDSA_SHA256,
				&signature::ECDSA_P256_SHA256_ASN1,
			),
			(
				&key_alg::ECDSA_P256,
				&sig_alg::ECDSA_SHA384,
				&signature::ECDSA_P256_SHA384_ASN1,
			),
			(
				&key_alg::ECDSA_P384,
				&sig_alg::ECDSA_SHA256,
				&signature::ECDSA_P384_SHA256_ASN1,
			),
			(
				&key_alg::ECDSA_P384,
				&sig_alg::ECDSA_SHA384,
				&signature::ECDSA_P384_SHA384_ASN1,
			),
			(
				&key_alg::ECDSA_P521,
				&sig_alg::ECDSA_SHA256,
				&signature::ECDSA_P521_SHA256_ASN1,
			),
			(
				&key_alg::ECDSA_P521,
				&sig_alg::ECDSA_SHA384,
				&signature::ECDSA_P521_SHA384_ASN1,
			),
			(
				&key_alg::ECDSA_P521,
				&sig_alg::ECDSA_SHA512,
				&signature::ECDSA_P521_SHA512_ASN1,
			),
			(&key_alg::ED25519, &sig_alg::ED25519, &signature::ED25519),
			(
				&key_alg::RSA,
				&sig_alg::RSA_PKCS1_SHA256,
				&signature::RSA_PKCS1_2048_8192_SHA256,
			),
			(
				&key_alg::RSA,
				&sig_alg::RSA_PKCS1_SHA384,
				&signature::RSA_PKCS1_2048_8192_SHA384,
			),
			(
				&key_alg::RSA,
				&sig_alg::RSA_PKCS1_SHA512,
				&signature::RSA_PKCS1_2048_8192_SHA512,
			),
		];
		let verification_algorithm = verification_algorithms
			.into_iter()
			.find_map(|(k, s, verification)| (k == key && s == algorithm).then_some(verification))
			.ok_or(Error::UnsupportedSignatureAlgorithm)?;

		signature::UnparsedPublicKey::new(verification_algorithm, public_key.der_bytes())
			.verify(message, signature_bytes)
			.map_err(|_| Error::SignatureVerificationFailed)
	}

	fn load_private_key(
		&self,
		key_der: &PrivateKeyDer<'_>,
		algorithm: Option<&'static KeyPairAlgorithm>,
	) -> Result<KeyPair, Error> {
		match algorithm {
			Some(alg) => from_der_and_sign_algo(key_der, alg),
			None => from_der(key_der),
		}
	}

	fn generate(
		&self,
		algorithm: &'static KeyPairAlgorithm,
		key_size: Option<RsaKeySize>,
	) -> Result<(KeyPair, PrivateKeyDer<'static>), Error> {
		match key_size {
			Some(key_size) => generate_rsa_for(algorithm, key_size),
			None => generate_for(algorithm),
		}
	}

	fn hash(&self, algorithm: HashAlgorithm, input: &[u8]) -> HashOutput {
		let algorithm = match algorithm {
			HashAlgorithm::Sha256 => &digest::SHA256,
			HashAlgorithm::Sha384 => &digest::SHA384,
			HashAlgorithm::Sha512 => &digest::SHA512,
		};
		HashOutput::new(digest::digest(algorithm, input).as_ref())
	}
}

fn generate_for(
	alg: &'static KeyPairAlgorithm,
) -> Result<(KeyPair, PrivateKeyDer<'static>), Error> {
	let rng = &SystemRandom::new();

	match signing_alg(alg)? {
		SignAlgo::EcDsa(sign_alg) => {
			let key_pair_doc = EcdsaKeyPair::generate_pkcs8(sign_alg, rng)._err()?;
			Ok((
				KeyPairKind::Ec(EcdsaKeyPair::from_pkcs8(sign_alg, key_pair_doc.as_ref())._err()?)
					.into_key_pair(alg),
				PrivateKeyDer::Pkcs8(key_pair_doc.as_ref().to_vec().into()),
			))
		},
		SignAlgo::EdDsa(_sign_alg) => {
			let key_pair_doc = Ed25519KeyPair::generate_pkcs8(rng)._err()?;
			Ok((
				KeyPairKind::Ed(Ed25519KeyPair::from_pkcs8(key_pair_doc.as_ref())._err()?)
					.into_key_pair(alg),
				PrivateKeyDer::Pkcs8(key_pair_doc.as_ref().to_vec().into()),
			))
		},
		#[cfg(feature = "aws_lc_rs")]
		SignAlgo::PqDsa(sign_alg) => {
			let key_pair = PqdsaKeyPair::generate(sign_alg)._err()?;
			let der = PrivateKeyDer::Pkcs8(key_pair.to_pkcs8v1()._err()?.as_ref().to_vec().into());
			Ok((KeyPairKind::Pq(key_pair).into_key_pair(alg), der))
		},
		SignAlgo::Rsa(sign_alg) => generate_rsa_inner(alg, sign_alg, KeySize::Rsa2048),
	}
}

fn generate_rsa_for(
	alg: &'static KeyPairAlgorithm,
	key_size: RsaKeySize,
) -> Result<(KeyPair, PrivateKeyDer<'static>), Error> {
	match signing_alg(alg)? {
		SignAlgo::Rsa(sign_alg) => {
			let key_size = match key_size {
				RsaKeySize::_2048 => KeySize::Rsa2048,
				RsaKeySize::_3072 => KeySize::Rsa3072,
				RsaKeySize::_4096 => KeySize::Rsa4096,
			};
			generate_rsa_inner(alg, sign_alg, key_size)
		},
		_ => Err(Error::KeyGenerationUnavailable),
	}
}

fn generate_rsa_inner(
	alg: &'static KeyPairAlgorithm,
	sign_alg: &'static dyn RsaEncoding,
	key_size: KeySize,
) -> Result<(KeyPair, PrivateKeyDer<'static>), Error> {
	let key_pair = RsaKeyPair::generate(key_size)._err()?;
	let der = PrivateKeyDer::Pkcs8(key_pair.as_der()._err()?.as_ref().to_vec().into());

	Ok((KeyPairKind::Rsa(key_pair, sign_alg).into_key_pair(alg), der))
}

fn from_der_and_sign_algo(
	key: &PrivateKeyDer<'_>,
	alg: &'static KeyPairAlgorithm,
) -> Result<KeyPair, Error> {
	let is_pkcs8 = matches!(key, PrivateKeyDer::Pkcs8(_));

	let rsa_key_pair_from = if is_pkcs8 {
		RsaKeyPair::from_pkcs8
	} else {
		RsaKeyPair::from_der
	};

	let serialized_der = key.secret_der();

	let kind = match signing_alg(alg)? {
		SignAlgo::EdDsa(_) => {
			KeyPairKind::Ed(Ed25519KeyPair::from_pkcs8_maybe_unchecked(serialized_der)._err()?)
		},
		SignAlgo::EcDsa(sign_alg) => {
			KeyPairKind::Ec(EcdsaKeyPair::from_private_key_der(sign_alg, serialized_der)._err()?)
		},
		SignAlgo::Rsa(sign_alg) => {
			KeyPairKind::Rsa(rsa_key_pair_from(serialized_der)._err()?, sign_alg)
		},
		// ML-DSA keys only come in PKCS#8
		#[cfg(feature = "aws_lc_rs")]
		SignAlgo::PqDsa(sign_alg) if is_pkcs8 => {
			KeyPairKind::Pq(PqdsaKeyPair::from_pkcs8(sign_alg, serialized_der)._err()?)
		},
		#[cfg(feature = "aws_lc_rs")]
		SignAlgo::PqDsa(_) => return Err(Error::CouldNotParseKeyPair),
	};

	Ok(kind.into_key_pair(alg))
}

fn from_der(key: &PrivateKeyDer<'_>) -> Result<KeyPair, Error> {
	let is_pkcs8 = matches!(key, PrivateKeyDer::Pkcs8(_));

	let der = key.secret_der();

	let rsa_key_pair_from = if is_pkcs8 {
		RsaKeyPair::from_pkcs8
	} else {
		RsaKeyPair::from_der
	};

	let (kind, alg) = if let Ok(edkp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
		(KeyPairKind::Ed(edkp), &ED25519)
	} else if let Ok(eckp) =
		EcdsaKeyPair::from_private_key_der(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, der)
	{
		(KeyPairKind::Ec(eckp), &ECDSA_P256_SHA256)
	} else if let Ok(eckp) =
		EcdsaKeyPair::from_private_key_der(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, der)
	{
		(KeyPairKind::Ec(eckp), &ECDSA_P384_SHA384)
	} else if let Ok(eckp) =
		EcdsaKeyPair::from_private_key_der(&signature::ECDSA_P521_SHA512_ASN1_SIGNING, der)
	{
		(KeyPairKind::Ec(eckp), &ECDSA_P521_SHA512)
	} else if let Ok(rsakp) = rsa_key_pair_from(der) {
		(
			KeyPairKind::Rsa(rsakp, &signature::RSA_PKCS1_SHA256),
			&RSA_PKCS1_SHA256,
		)
	} else if is_pkcs8 {
		return [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87]
			.into_iter()
			.find_map(|alg| from_der_and_sign_algo(key, alg).ok())
			.ok_or(Error::CouldNotParseKeyPair);
	} else {
		return Err(Error::CouldNotParseKeyPair);
	};

	Ok(kind.into_key_pair(alg))
}

/// A key pair variant
#[allow(clippy::large_enum_variant)]
enum KeyPairKind {
	/// A Ecdsa key pair
	Ec(EcdsaKeyPair),
	/// A Ed25519 key pair
	Ed(Ed25519KeyPair),
	/// A Pqdsa key pair
	#[cfg(feature = "aws_lc_rs")]
	Pq(PqdsaKeyPair),
	/// A RSA key pair
	Rsa(RsaKeyPair, &'static dyn RsaEncoding),
}

impl KeyPairKind {
	fn into_key_pair(self, alg: &'static KeyPairAlgorithm) -> KeyPair {
		KeyPair::from_signing_key(Box::new(AwsLcSigningKey { kind: self, alg }))
	}
}

struct AwsLcSigningKey {
	kind: KeyPairKind,
	alg: &'static KeyPairAlgorithm,
}

impl PublicKeyData for AwsLcSigningKey {
	fn der_bytes(&self) -> &[u8] {
		match &self.kind {
			KeyPairKind::Ec(kp) => kp.public_key().as_ref(),
			KeyPairKind::Ed(kp) => kp.public_key().as_ref(),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairKind::Pq(kp) => kp.public_key().as_ref(),
			KeyPairKind::Rsa(kp, _) => kp.public_key().as_ref(),
		}
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.alg.key_algorithm()
	}
}

impl SigningKey for AwsLcSigningKey {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		Ok(match &self.kind {
			KeyPairKind::Ec(kp) => {
				let system_random = SystemRandom::new();
				let signature = kp.sign(&system_random, msg)._err()?;
				signature.as_ref().to_owned()
			},
			KeyPairKind::Ed(kp) => kp.sign(msg).as_ref().to_owned(),
			#[cfg(feature = "aws_lc_rs")]
			KeyPairKind::Pq(kp) => {
				let mut signature = vec![0; kp.algorithm().signature_len()];
				kp.sign(msg, &mut signature)._err()?;
				signature
			},
			KeyPairKind::Rsa(kp, padding_alg) => {
				let system_random = SystemRandom::new();
				let mut signature = vec![0; kp.public_modulus_len()];
				kp.sign(*padding_alg, &system_random, msg, &mut signature)
					._err()?;
				signature
			},
		})
	}

	fn algorithm(&self) -> &'static SignatureAlgorithm {
		self.alg.signature_algorithm()
	}
}

#[derive(Clone, Copy, Debug)]
enum SignAlgo {
	EcDsa(&'static EcdsaSigningAlgorithm),
	EdDsa(&'static EdDSAParameters),
	#[cfg(feature = "aws_lc_rs")]
	PqDsa(&'static PqdsaSigningAlgorithm),
	Rsa(&'static dyn RsaEncoding),
}

/// The backend primitive implementing `alg`, or an error if the backend doesn't support it
fn signing_alg(alg: &KeyPairAlgorithm) -> Result<SignAlgo, Error> {
	SUPPORTED_ALGORITHMS
		.iter()
		.find_map(|(supported, sign_alg)| (*supported == alg).then_some(*sign_alg))
		.ok_or(Error::KeyPairAlgorithmUnavailable)
}

const SUPPORTED_ALGORITHMS: &[(&KeyPairAlgorithm, SignAlgo)] = &[
	(
		&RSA_PKCS1_SHA256,
		SignAlgo::Rsa(&signature::RSA_PKCS1_SHA256),
	),
	(
		&RSA_PKCS1_SHA384,
		SignAlgo::Rsa(&signature::RSA_PKCS1_SHA384),
	),
	(
		&RSA_PKCS1_SHA512,
		SignAlgo::Rsa(&signature::RSA_PKCS1_SHA512),
	),
	(
		&ECDSA_P256_SHA256,
		SignAlgo::EcDsa(&signature::ECDSA_P256_SHA256_ASN1_SIGNING),
	),
	(
		&ECDSA_P384_SHA384,
		SignAlgo::EcDsa(&signature::ECDSA_P384_SHA384_ASN1_SIGNING),
	),
	(
		&ECDSA_P521_SHA256,
		SignAlgo::EcDsa(&signature::ECDSA_P521_SHA256_ASN1_SIGNING),
	),
	(
		&ECDSA_P521_SHA384,
		SignAlgo::EcDsa(&signature::ECDSA_P521_SHA384_ASN1_SIGNING),
	),
	(
		&ECDSA_P521_SHA512,
		SignAlgo::EcDsa(&signature::ECDSA_P521_SHA512_ASN1_SIGNING),
	),
	(&ED25519, SignAlgo::EdDsa(&signature::ED25519)),
	#[cfg(feature = "aws_lc_rs")]
	(&ML_DSA_44, SignAlgo::PqDsa(&ML_DSA_44_SIGNING)),
	#[cfg(feature = "aws_lc_rs")]
	(&ML_DSA_65, SignAlgo::PqDsa(&ML_DSA_65_SIGNING)),
	#[cfg(feature = "aws_lc_rs")]
	(&ML_DSA_87, SignAlgo::PqDsa(&ML_DSA_87_SIGNING)),
];

impl<T> ExternalError<T> for Result<T, ring_error::KeyRejected> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|e| Error::RingKeyRejected(e.to_string()))
	}
}

impl<T> ExternalError<T> for Result<T, ring_error::Unspecified> {
	fn _err(self) -> Result<T, Error> {
		self.map_err(|_| Error::RingUnspecified)
	}
}

#[cfg(test)]
mod tests {
	#[cfg(feature = "aws_lc_rs")]
	use pki_types::PrivatePkcs8KeyDer;

	use super::*;

	#[test]
	fn sha256_known_answer() {
		assert_eq!(
			default_provider()
				.hash(HashAlgorithm::Sha256, b"abc")
				.as_ref(),
			[
				0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
				0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
				0xf2, 0x00, 0x15, 0xad,
			]
		);
	}

	#[cfg(feature = "aws_lc_rs")]
	#[test]
	fn ml_dsa_round_trip() {
		let provider = default_provider();
		for algorithm in [&ML_DSA_44, &ML_DSA_65, &ML_DSA_87] {
			let (_, der) = KeyPair::generate_for(algorithm, provider).unwrap();
			let private_key = PrivatePkcs8KeyDer::from(der.secret_der());

			let loaded =
				KeyPair::from_pkcs8_der_and_sign_algo(&private_key, algorithm, provider).unwrap();
			assert!(loaded.is_compatible(algorithm));

			let detected = KeyPair::from_der(&der, provider).unwrap();
			assert!(detected.is_compatible(algorithm));

			let message = b"stable ML-DSA provider";
			let signature = loaded.sign(message).unwrap();
			provider
				.verify(
					message,
					&signature,
					&loaded,
					algorithm.signature_algorithm(),
				)
				.unwrap();

			#[cfg(feature = "x509-parser")]
			{
				let request = crate::CertificateParams::default()
					.serialize_request(&loaded)
					.unwrap();
				let parsed =
					crate::CertificateSigningRequestParams::from_der(request.der(), provider)
						.unwrap();
				assert_eq!(parsed.public_key.key_algorithm(), algorithm.key_algorithm());
			}
		}
	}
}
