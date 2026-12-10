//! The built-in AWS-LC cryptography provider.

use aws_lc_rs::digest;

use super::{CryptoProvider, HashAlgorithm, HashOutput};

/// Return rcgen's built-in AWS-LC provider.
pub fn default_provider() -> &'static dyn CryptoProvider {
	&AwsLcProvider
}

#[derive(Debug)]
struct AwsLcProvider;

impl CryptoProvider for AwsLcProvider {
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
