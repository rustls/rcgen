//! The built-in AWS-LC cryptography provider.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, VerificationAlgorithm};

use super::{CryptoProvider, HashAlgorithm, HashOutput};
use crate::{key_alg, sig_alg, Error, PublicKeyData, SignatureAlgorithm};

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

	fn hash(&self, algorithm: HashAlgorithm, input: &[u8]) -> HashOutput {
		let algorithm = match algorithm {
			HashAlgorithm::Sha256 => &digest::SHA256,
			HashAlgorithm::Sha384 => &digest::SHA384,
			HashAlgorithm::Sha512 => &digest::SHA512,
		};
		HashOutput::new(digest::digest(algorithm, input).as_ref())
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
