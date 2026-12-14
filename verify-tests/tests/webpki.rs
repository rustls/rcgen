use std::time::Duration as StdDuration;

#[cfg(feature = "aws_lc_rs")]
use aws_lc_rs::signature::{
	PqdsaKeyPair, PqdsaSigningAlgorithm, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING,
};
#[cfg(feature = "pem")]
use pki_types::pem::PemObject;
use pki_types::{
	CertificateDer, PrivateKeyDer, ServerName, SignatureVerificationAlgorithm, UnixTime,
};
use rcgen::{
	BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
	Error, ExtendedKeyUsagePurpose, Issuer, KeyIdMethod, KeyUsagePurpose, PathLenConstraint,
	PublicKeyData, RevocationReason, RevokedCertParams, SerialNumber, SigningKey,
	ECDSA_P384_SHA384,
};
#[cfg(feature = "x509-parser")]
use rcgen::{CertificateSigningRequestParams, DnValue};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, EcdsaSigningAlgorithm, Ed25519KeyPair, KeyPair as _};
#[cfg(feature = "pem")]
use ring::signature::{RsaEncoding, RsaKeyPair};
use time::{Duration, OffsetDateTime};
use verify_tests as util;
use webpki::{
	anchor_from_trusted_cert, BorrowedCertRevocationList, CertRevocationList, EndEntityCert,
	KeyUsage, RevocationOptionsBuilder,
};

fn sign_msg_ecdsa(
	key_der: PrivateKeyDer<'_>,
	msg: &[u8],
	alg: &'static EcdsaSigningAlgorithm,
) -> Vec<u8> {
	let key_pair =
		EcdsaKeyPair::from_pkcs8(alg, key_der.secret_der(), &ring::rand::SystemRandom::new())
			.unwrap();
	let system_random = SystemRandom::new();
	let signature = key_pair.sign(&system_random, msg).unwrap();
	signature.as_ref().to_vec()
}

fn sign_msg_ed25519(key_der: PrivateKeyDer<'_>, msg: &[u8]) -> Vec<u8> {
	let key_pair = Ed25519KeyPair::from_pkcs8_maybe_unchecked(key_der.secret_der()).unwrap();
	let signature = key_pair.sign(msg);
	signature.as_ref().to_vec()
}

#[cfg(feature = "aws_lc_rs")]
fn sign_msg_pq(
	key_der: PrivateKeyDer<'_>,
	msg: &[u8],
	alg: &'static PqdsaSigningAlgorithm,
) -> Vec<u8> {
	let key_pair = PqdsaKeyPair::from_pkcs8(alg, key_der.secret_der()).unwrap();
	let mut sig = vec![0; alg.signature_len()];
	key_pair.sign(msg, &mut sig).unwrap();
	sig.to_owned()
}

#[cfg(feature = "pem")]
fn sign_msg_rsa(
	key_der: PrivateKeyDer<'_>,
	msg: &[u8],
	encoding: &'static dyn RsaEncoding,
) -> Vec<u8> {
	let key_pair = RsaKeyPair::from_pkcs8(key_der.secret_der()).unwrap();
	let system_random = SystemRandom::new();
	let mut signature = vec![0; key_pair.public().modulus_len()];
	key_pair
		.sign(encoding, &system_random, msg, &mut signature)
		.unwrap();
	signature
}

#[cfg_attr(not(feature = "pem"), allow(unused))]
fn check_cert<'k, 'b>(
	cert_der: &CertificateDer<'_>,
	cert: &Certificate,
	key_der: PrivateKeyDer<'k>,
	alg: &dyn SignatureVerificationAlgorithm,
	sign_fn: impl FnOnce(PrivateKeyDer<'k>, &'b [u8]) -> Vec<u8>,
) {
	#[cfg(feature = "pem")]
	{
		println!("{}", cert.pem());
	}
	check_cert_ca(cert_der, key_der, cert_der, alg, alg, sign_fn);
}

fn check_cert_ca<'k, 'b>(
	cert_der: &CertificateDer<'_>,
	key_der: PrivateKeyDer<'k>,
	ca_der: &CertificateDer<'_>,
	cert_alg: &dyn SignatureVerificationAlgorithm,
	ca_alg: &dyn SignatureVerificationAlgorithm,
	sign_fn: impl FnOnce(PrivateKeyDer<'k>, &'b [u8]) -> Vec<u8>,
) {
	let trust_anchor = anchor_from_trusted_cert(ca_der).unwrap();
	let trust_anchor_list = &[trust_anchor];
	let end_entity_cert = EndEntityCert::try_from(cert_der).unwrap();

	// Set time to Jan 10, 2004
	let time = UnixTime::since_unix_epoch(StdDuration::from_secs(0x40_00_00_00));

	// (1/3) Check whether the cert is valid
	end_entity_cert
		.verify_for_usage(
			&[cert_alg, ca_alg],
			&trust_anchor_list[..],
			&[],
			time,
			KeyUsage::server_auth(),
			None,
			None,
		)
		.expect("valid TLS server cert");

	// (2/3) Check that the cert is valid for the given DNS name
	let dns_name = ServerName::try_from("crabs.crabs").unwrap();
	end_entity_cert
		.verify_is_valid_for_subject_name(&dns_name)
		.expect("valid for DNS name");

	// (3/3) Check that a message signed by the cert is valid.
	let msg = b"Hello, World! This message is signed.";
	let signature = sign_fn(key_der, msg);
	end_entity_cert
		.verify_signature(cert_alg, msg, &signature)
		.expect("signature is valid");
}

#[test]
fn test_webpki() {
	let (params, key_pair, key_der) = util::default_params();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	let sign_fn =
		|key_der, msg| sign_msg_ecdsa(key_der, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[test]
fn test_webpki_256() {
	let (params, _, _) = util::default_params();
	let (key_pair, key_der) = util::provider()
		.generate(&rcgen::ECDSA_P256_SHA256, None)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P256_SHA256_ASN1_SIGNING);
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ECDSA_P256_SHA256,
		sign_fn,
	);
}

#[test]
fn test_webpki_384() {
	let (params, _, _) = util::default_params();
	let (key_pair, key_der) = util::provider()
		.generate(&rcgen::ECDSA_P384_SHA384, None)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[test]
fn test_webpki_25519() {
	let (params, _, _) = util::default_params();
	let (key_pair, key_der) = util::provider().generate(&rcgen::ED25519, None).unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ED25519,
		sign_msg_ed25519,
	);
}

#[cfg(feature = "pem")]
#[test]
fn test_webpki_25519_v1_given() {
	let (params, _, _) = util::default_params();
	let key_der =
		PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V1.as_bytes()).unwrap();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V1.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ED25519,
		sign_msg_ed25519,
	);
}

#[cfg(feature = "pem")]
#[test]
fn test_webpki_25519_v2_given() {
	let (params, _, _) = util::default_params();
	let key_der =
		PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V2.as_bytes()).unwrap();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V2.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ED25519,
		sign_msg_ed25519,
	);
}

#[cfg(feature = "pem")]
#[test]
fn test_webpki_rsa_given() {
	let (params, _, _) = util::default_params();
	let key_der = PrivateKeyDer::from_pem_slice(util::RSA_TEST_KEY_PAIR_PEM.as_bytes()).unwrap();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::RSA_TEST_KEY_PAIR_PEM.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::RSA_PKCS1_2048_8192_SHA256,
		|key_der, msg| sign_msg_rsa(key_der, msg, &signature::RSA_PKCS1_SHA256),
	);
}

#[cfg(feature = "aws_lc_rs")]
#[test]
fn test_webpki_ml_dsa() {
	let (params, _, _) = util::default_params();
	for (rcgen_alg, webpki_alg, signing_alg) in ML_DSA_ALGS {
		let (key_pair, key_der) = util::provider().generate(rcgen_alg, None).unwrap();
		let cert = params.self_signed(&key_pair, util::provider()).unwrap();

		// Now verify the certificate.
		let sign_fn = |cert, msg| sign_msg_pq(cert, msg, signing_alg);
		check_cert(cert.der(), &cert, key_der, *webpki_alg, sign_fn);
	}
}

#[cfg(feature = "aws_lc_rs")]
const ML_DSA_ALGS: &[(
	&rcgen::KeyPairAlgorithm,
	&dyn SignatureVerificationAlgorithm,
	&PqdsaSigningAlgorithm,
)] = &[
	(
		&rcgen::ML_DSA_44,
		webpki::aws_lc_rs::ML_DSA_44,
		&ML_DSA_44_SIGNING,
	),
	(
		&rcgen::ML_DSA_65,
		webpki::aws_lc_rs::ML_DSA_65,
		&ML_DSA_65_SIGNING,
	),
	(
		&rcgen::ML_DSA_87,
		webpki::aws_lc_rs::ML_DSA_87,
		&ML_DSA_87_SIGNING,
	),
];

#[cfg(feature = "pem")]
#[test]
fn test_webpki_rsa_combinations_given() {
	let configs: &[(_, _, &'static dyn signature::RsaEncoding)] = &[
		(
			&rcgen::RSA_PKCS1_SHA256,
			webpki::ring::RSA_PKCS1_2048_8192_SHA256,
			&signature::RSA_PKCS1_SHA256,
		),
		(
			&rcgen::RSA_PKCS1_SHA384,
			webpki::ring::RSA_PKCS1_2048_8192_SHA384,
			&signature::RSA_PKCS1_SHA384,
		),
		(
			&rcgen::RSA_PKCS1_SHA512,
			webpki::ring::RSA_PKCS1_2048_8192_SHA512,
			&signature::RSA_PKCS1_SHA512,
		),
	];
	for c in configs {
		let (params, _, _) = util::default_params();
		let key_der =
			PrivateKeyDer::from_pem_slice(util::RSA_TEST_KEY_PAIR_PEM.as_bytes()).unwrap();
		let key_pair = util::provider()
			.load_private_key(
				&PrivateKeyDer::from_pem_slice(util::RSA_TEST_KEY_PAIR_PEM.as_bytes()).unwrap(),
				Some(c.0),
			)
			.unwrap();
		let cert = params.self_signed(&key_pair, util::provider()).unwrap();

		// Now verify the certificate.
		check_cert(cert.der(), &cert, key_der, c.1, |key_der, msg| {
			sign_msg_rsa(key_der, msg, c.2)
		});
	}
}

#[test]
fn test_webpki_separate_ca() {
	let (mut ca_params, ca_key, _) = util::default_params();
	ca_params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let ca_cert = ca_params.self_signed(&ca_key, util::provider()).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");

	let (key_pair, key_der) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let ca = Issuer::new(ca_params, ca_key);
	let cert = params.signed_by(&key_pair, &ca, util::provider()).unwrap();
	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert_ca(
		cert.der(),
		key_der,
		ca_cert.der(),
		webpki::ring::ECDSA_P384_SHA384,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[test]
fn test_webpki_separate_ca_with_other_signing_alg() {
	let (mut ca_params, _, _) = util::default_params();
	ca_params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let (ca_key, _) = util::provider()
		.generate(&rcgen::ECDSA_P256_SHA256, None)
		.unwrap();
	let ca_cert = ca_params.self_signed(&ca_key, util::provider()).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");

	let (key_pair, key_der) = util::provider().generate(&rcgen::ED25519, None).unwrap();
	let ca = Issuer::new(ca_params, ca_key);
	let cert = params.signed_by(&key_pair, &ca, util::provider()).unwrap();
	check_cert_ca(
		cert.der(),
		key_der,
		ca_cert.der(),
		webpki::ring::ED25519,
		webpki::ring::ECDSA_P256_SHA256,
		sign_msg_ed25519,
	);
}

#[test]
fn from_remote() {
	struct Remote(EcdsaKeyPair);

	impl SigningKey for Remote {
		fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
			let system_random = SystemRandom::new();
			self.0
				.sign(&system_random, msg)
				.map(|s| s.as_ref().to_owned())
				.map_err(|_| Error::RingUnspecified)
		}

		fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
			&rcgen::sig_alg::ECDSA_SHA256
		}
	}

	impl PublicKeyData for Remote {
		fn der_bytes(&self) -> &[u8] {
			self.0.public_key().as_ref()
		}

		fn key_algorithm(&self) -> &'static rcgen::PublicKeyAlgorithm {
			&rcgen::key_alg::ECDSA_P256
		}
	}

	let rng = ring::rand::SystemRandom::new();
	let (_, key_der) = util::provider()
		.generate(&rcgen::ECDSA_P256_SHA256, None)
		.unwrap();
	let remote = EcdsaKeyPair::from_pkcs8(
		&signature::ECDSA_P256_SHA256_ASN1_SIGNING,
		key_der.secret_der(),
		&rng,
	)
	.unwrap();
	let key_pair = EcdsaKeyPair::from_pkcs8(
		&signature::ECDSA_P256_SHA256_ASN1_SIGNING,
		key_der.secret_der(),
		&rng,
	)
	.unwrap();
	let remote = Remote(remote);

	let (params, _, _) = util::default_params();
	let cert = params.self_signed(&remote, util::provider()).unwrap();

	// Now verify the certificate.
	let sign_fn = move |_, msg| {
		let system_random = SystemRandom::new();
		let signature = key_pair.sign(&system_random, msg).unwrap();
		signature.as_ref().to_vec()
	};
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ECDSA_P256_SHA256,
		sign_fn,
	);
}

/*
// TODO https://github.com/briansmith/webpki/issues/134
// TODO https://github.com/briansmith/webpki/issues/135
#[test]
fn test_webpki_separate_ca_name_constraints() {
	let mut params = util::default_params();
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	// TODO also test permitted subtrees without a DirectoryName once webpki supports it.
	params.name_constraints = Some(
		NameConstraints::new(
			vec![
				GeneralSubtree::DnsName("dev".to_string()),
				GeneralSubtree::DirectoryName(rcgen::DistinguishedName::new()),
			],
			Vec::new(),
		)
		.unwrap(),
	);

	let ca_cert = Certificate::from_params(params).unwrap();
	println!("{}", ca_cert.serialize_pem().unwrap());

	let ca_der = ca_cert.serialize_der().unwrap();

	let mut params = CertificateParams::new(vec!["crabs.dev".to_string()]);
	params.distinguished_name = rcgen::DistinguishedName::new();
	//params.distinguished_name.push(DnType::OrganizationName, "Crab widgits SE");
	//params.distinguished_name.push(DnType::CommonName, "Dev domain");
	let cert = Certificate::from_params(params).unwrap();
	let cert_der = cert.serialize_der_with_signer(&ca_cert).unwrap();
	println!("{}", cert.serialize_pem_with_signer(&ca_cert).unwrap());

	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg,
		&signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert_ca(&cert_der, &cert, &ca_der,
		&webpki::ECDSA_P384_SHA384, &webpki::ECDSA_P384_SHA384, sign_fn);
}
*/

#[cfg(feature = "x509-parser")]
#[test]
fn test_webpki_imported_ca() {
	let (mut params, ca_key, _) = util::default_params();
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	params.key_usages.push(KeyUsagePurpose::KeyCertSign);
	let ca_cert = params.self_signed(&ca_key, util::provider()).unwrap();

	let ca = Issuer::from_ca_cert_der(ca_cert.der(), ca_key).unwrap();
	assert_eq!(ca.key_usages(), &[KeyUsagePurpose::KeyCertSign]);

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");
	let (cert_key, cert_key_der) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let cert = params.signed_by(&cert_key, &ca, util::provider()).unwrap();

	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert_ca(
		cert.der(),
		cert_key_der,
		ca_cert.der(),
		webpki::ring::ECDSA_P384_SHA384,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[cfg(feature = "x509-parser")]
#[test]
fn test_webpki_imported_ca_with_printable_string() {
	let (mut params, ca_key, _) = util::default_params();
	params.distinguished_name.push(
		DnType::CountryName,
		DnValue::PrintableString("US".try_into().unwrap()),
	);
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let ca_cert = params.self_signed(&ca_key, util::provider()).unwrap();
	let ca = Issuer::from_ca_cert_der(ca_cert.der(), ca_key).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");
	let (cert_key, cert_key_der) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let cert = params.signed_by(&cert_key, &ca, util::provider()).unwrap();

	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert_ca(
		cert.der(),
		cert_key_der,
		ca_cert.der(),
		webpki::ring::ECDSA_P384_SHA384,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[cfg(feature = "x509-parser")]
#[test]
fn test_certificate_from_csr() {
	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");

	let eku_test = vec![
		ExtendedKeyUsagePurpose::Any,
		ExtendedKeyUsagePurpose::ClientAuth,
		ExtendedKeyUsagePurpose::CodeSigning,
		ExtendedKeyUsagePurpose::EmailProtection,
		ExtendedKeyUsagePurpose::OcspSigning,
		ExtendedKeyUsagePurpose::ServerAuth,
		ExtendedKeyUsagePurpose::TimeStamping,
	];
	for eku in &eku_test {
		params.insert_extended_key_usage(eku.clone());
	}

	let (cert_key, cert_key_der) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let csr = params.serialize_request(&cert_key).unwrap();
	let csr = CertificateSigningRequestParams::from_der(csr.der(), util::provider()).unwrap();

	let ekus_contained = &csr.params.extended_key_usages;
	for eku in &eku_test {
		assert!(ekus_contained.contains(eku));
	}

	let (mut ca_params, ca_key, _) = util::default_params();
	ca_params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	for eku in &eku_test {
		ca_params.insert_extended_key_usage(eku.clone());
	}
	let ekus_contained = &ca_params.extended_key_usages;
	for eku in &eku_test {
		assert!(ekus_contained.contains(eku));
	}

	let ca_cert = ca_params.self_signed(&ca_key, util::provider()).unwrap();

	let ekus_contained = &ca_params.extended_key_usages;
	for eku in &eku_test {
		assert!(ekus_contained.contains(eku));
	}

	let ekus = ca_params.extended_key_usages.clone();
	let ca = Issuer::new(ca_params, ca_key);
	let cert = csr.signed_by(&ca, util::provider()).unwrap();

	let ekus_contained = &csr.params.extended_key_usages;
	for eku in &eku_test {
		assert!(ekus_contained.contains(eku));
	}

	for eku in &eku_test {
		assert!(ekus.contains(eku));
	}

	let sign_fn =
		|key_der, msg| sign_msg_ecdsa(key_der, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert_ca(
		cert.der(),
		cert_key_der,
		ca_cert.der(),
		webpki::ring::ECDSA_P384_SHA384,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[test]
fn test_webpki_serial_number() {
	let (mut params, key_pair, key_der) = util::default_params();
	params.serial_number = Some(vec![0, 1, 2].into());
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	let sign_fn = |cert, msg| sign_msg_ecdsa(cert, msg, &signature::ECDSA_P384_SHA384_ASN1_SIGNING);
	check_cert(
		cert.der(),
		&cert,
		key_der,
		webpki::ring::ECDSA_P384_SHA384,
		sign_fn,
	);
}

#[test]
fn test_webpki_crl_parse() {
	// Create a CRL with one revoked cert, and an issuer to sign the CRL.
	let (crl_params, crl, _) = util::test_crl();
	let revoked_cert = crl_params.revoked_certs.first().unwrap();

	// We should be able to parse the CRL DER without error.
	let webpki_crl = CertRevocationList::from(
		BorrowedCertRevocationList::from_der(crl.der()).expect("failed to parse CRL DER"),
	);

	// We should be able to find the revoked cert with the expected properties.
	let webpki_revoked_cert = webpki_crl
		.find_serial(revoked_cert.serial_number.as_ref())
		.expect("failed to parse revoked certs in CRL")
		.expect("failed to find expected revoked cert in CRL");
	assert_eq!(
		webpki_revoked_cert.serial_number,
		revoked_cert.serial_number.as_ref()
	);
	assert_eq!(
		webpki_revoked_cert.reason_code.unwrap() as u64,
		revoked_cert.reason_code.unwrap() as u64
	);
	assert_eq!(
		webpki_revoked_cert.revocation_date,
		UnixTime::since_unix_epoch(StdDuration::from_secs(
			revoked_cert.revocation_time.unix_timestamp() as u64
		))
	);
}

#[test]
fn test_webpki_crl_revoke() {
	// Create an issuer CA.
	let alg = &rcgen::ECDSA_P256_SHA256;
	let (mut issuer, _, _) = util::default_params();
	issuer.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	issuer.key_usages = vec![
		KeyUsagePurpose::KeyCertSign,
		KeyUsagePurpose::DigitalSignature,
		KeyUsagePurpose::CrlSign,
	];
	let (issuer_key, _) = util::provider().generate(alg, None).unwrap();
	let issuer_cert = issuer.self_signed(&issuer_key, util::provider()).unwrap();

	// Create an end entity cert issued by the issuer.
	let (mut ee, _, _) = util::default_params();
	ee.basic_constraints = None;
	ee.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
	ee.serial_number = Some(SerialNumber::from(99999));
	let (ee_key, _) = util::provider().generate(alg, None).unwrap();
	let issuer = Issuer::new(issuer, issuer_key);
	let ee_cert = ee.signed_by(&ee_key, &issuer, util::provider()).unwrap();

	// Set up webpki's verification requirements.
	let trust_anchor = anchor_from_trusted_cert(issuer_cert.der()).unwrap();
	let trust_anchor_list = &[trust_anchor];
	let end_entity_cert = EndEntityCert::try_from(ee_cert.der()).unwrap();
	let unix_time = 0x40_00_00_00;
	let time = UnixTime::since_unix_epoch(StdDuration::from_secs(unix_time));

	// The end entity cert should validate with the issuer without error.
	end_entity_cert
		.verify_for_usage(
			&[webpki::ring::ECDSA_P256_SHA256],
			&trust_anchor_list[..],
			&[],
			time,
			KeyUsage::client_auth(),
			None,
			None,
		)
		.expect("failed to validate ee cert with issuer");

	// Generate a CRL with the issuer that revokes the EE cert.
	let mut revoked_certs = RevokedCertParams::new(
		ee.serial_number.clone().unwrap(),
		OffsetDateTime::from_unix_timestamp(unix_time as i64).unwrap(),
	);
	revoked_certs.reason_code = Some(RevocationReason::KeyCompromise);

	let now = OffsetDateTime::from_unix_timestamp(unix_time as i64).unwrap();
	let mut crl_params = CertificateRevocationListParams::new(
		now,
		now + Duration::weeks(1),
		SerialNumber::from(1234),
		KeyIdMethod::Sha256,
	);
	crl_params.revoked_certs.push(revoked_certs);
	let crl = crl_params.signed_by(&issuer, util::provider()).unwrap();

	let crl = CertRevocationList::from(BorrowedCertRevocationList::from_der(crl.der()).unwrap());

	// The end entity cert should **not** validate when we provide a CRL that revokes the EE cert.
	let result = end_entity_cert.verify_for_usage(
		&[webpki::ring::ECDSA_P256_SHA256],
		&trust_anchor_list[..],
		&[],
		time,
		KeyUsage::client_auth(),
		Some(RevocationOptionsBuilder::new(&[&crl]).unwrap().build()),
		None,
	);
	assert!(matches!(result, Err(webpki::Error::CertRevoked)));
}

#[test]
fn test_webpki_cert_crl_dps() {
	let der = util::cert_with_crl_dps();
	let cert = CertificateDer::from(der);
	webpki::EndEntityCert::try_from(&cert).expect("failed to parse cert with CRL DPs ext");
	// Webpki doesn't expose the parsed CRL distribution extension, so we can't interrogate that
	// it matches the expected form. See `openssl.rs` for more extensive coverage.
}
