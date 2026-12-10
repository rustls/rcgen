//! The built-in `ring` cryptography provider.

use ::ring::rand::SystemRandom;
use ::ring::signature::{
	self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, EdDSAParameters, KeyPair as _,
	RsaEncoding, RsaKeyPair, VerificationAlgorithm,
};
use ::ring::{digest, error as ring_error};
use pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

use super::{CryptoProvider, HashAlgorithm, HashOutput};
use crate::error::ExternalError;
use crate::sign_algo::algo::*;
use crate::{
	key_alg, sig_alg, Error, KeyPair, KeyPairAlgorithm, PublicKeyAlgorithm, PublicKeyData,
	RsaKeySize, SignatureAlgorithm, SigningKey,
};

/// Return rcgen's built-in `ring` provider.
pub fn default_provider() -> &'static dyn CryptoProvider {
	&RingProvider
}

#[derive(Debug)]
struct RingProvider;

impl CryptoProvider for RingProvider {
	fn verify(
		&self,
		message: &[u8],
		signature_bytes: &[u8],
		public_key: &dyn PublicKeyData,
		algorithm: &'static SignatureAlgorithm,
	) -> Result<(), Error> {
		let key = public_key.key_algorithm();
		let verification_algorithms: [(_, _, &'static dyn VerificationAlgorithm); 8] = [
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
			Some(_) => Err(Error::KeyGenerationUnavailable),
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
				KeyPairKind::Ec(
					EcdsaKeyPair::from_pkcs8(sign_alg, key_pair_doc.as_ref(), rng)._err()?,
				)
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
		// Ring doesn't have RSA key generation yet:
		// https://github.com/briansmith/ring/issues/219
		// https://github.com/briansmith/ring/pull/733
		SignAlgo::Rsa(_sign_alg) => Err(Error::KeyGenerationUnavailable),
	}
}

fn from_pkcs8_der_and_sign_algo(
	pkcs8: &PrivatePkcs8KeyDer<'_>,
	alg: &'static KeyPairAlgorithm,
) -> Result<KeyPair, Error> {
	let rng = &SystemRandom::new();
	let serialized_der = pkcs8.secret_pkcs8_der();

	let kind = match signing_alg(alg)? {
		SignAlgo::EdDsa(_) => {
			KeyPairKind::Ed(Ed25519KeyPair::from_pkcs8_maybe_unchecked(serialized_der)._err()?)
		},
		SignAlgo::EcDsa(sign_alg) => {
			KeyPairKind::Ec(EcdsaKeyPair::from_pkcs8(sign_alg, serialized_der, rng)._err()?)
		},
		SignAlgo::Rsa(sign_alg) => {
			KeyPairKind::Rsa(RsaKeyPair::from_pkcs8(serialized_der)._err()?, sign_alg)
		},
	};

	Ok(kind.into_key_pair(alg))
}

fn from_der_and_sign_algo(
	key: &PrivateKeyDer<'_>,
	alg: &'static KeyPairAlgorithm,
) -> Result<KeyPair, Error> {
	if let PrivateKeyDer::Pkcs8(key) = key {
		from_pkcs8_der_and_sign_algo(key, alg)
	} else {
		Err(Error::CouldNotParseKeyPair)
	}
}

fn from_der(key: &PrivateKeyDer<'_>) -> Result<KeyPair, Error> {
	let PrivateKeyDer::Pkcs8(pkcs8) = key else {
		return Err(Error::CouldNotParseKeyPair);
	};
	let pkcs8 = pkcs8.secret_pkcs8_der();
	let rng = SystemRandom::new();
	let (kind, alg) = if let Ok(edkp) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8) {
		(KeyPairKind::Ed(edkp), &ED25519)
	} else if let Ok(eckp) =
		EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
	{
		(KeyPairKind::Ec(eckp), &ECDSA_P256_SHA256)
	} else if let Ok(eckp) =
		EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P384_SHA384_ASN1_SIGNING, pkcs8, &rng)
	{
		(KeyPairKind::Ec(eckp), &ECDSA_P384_SHA384)
	} else if let Ok(rsakp) = RsaKeyPair::from_pkcs8(pkcs8) {
		(
			KeyPairKind::Rsa(rsakp, &signature::RSA_PKCS1_SHA256),
			&RSA_PKCS1_SHA256,
		)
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
	/// A RSA key pair
	Rsa(RsaKeyPair, &'static dyn RsaEncoding),
}

impl KeyPairKind {
	fn into_key_pair(self, alg: &'static KeyPairAlgorithm) -> KeyPair {
		KeyPair::from_signing_key(Box::new(RingSigningKey { kind: self, alg }))
	}
}

struct RingSigningKey {
	kind: KeyPairKind,
	alg: &'static KeyPairAlgorithm,
}

impl PublicKeyData for RingSigningKey {
	fn der_bytes(&self) -> &[u8] {
		match &self.kind {
			KeyPairKind::Ec(kp) => kp.public_key().as_ref(),
			KeyPairKind::Ed(kp) => kp.public_key().as_ref(),
			KeyPairKind::Rsa(kp, _) => kp.public_key().as_ref(),
		}
	}

	fn key_algorithm(&self) -> &'static PublicKeyAlgorithm {
		self.alg.key_algorithm()
	}
}

impl SigningKey for RingSigningKey {
	fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
		Ok(match &self.kind {
			KeyPairKind::Ec(kp) => {
				let system_random = SystemRandom::new();
				let signature = kp.sign(&system_random, msg)._err()?;
				signature.as_ref().to_owned()
			},
			KeyPairKind::Ed(kp) => kp.sign(msg).as_ref().to_owned(),
			KeyPairKind::Rsa(kp, padding_alg) => {
				let system_random = SystemRandom::new();
				let mut signature = vec![0; kp.public().modulus_len()];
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
	(&ED25519, SignAlgo::EdDsa(&signature::ED25519)),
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
}
