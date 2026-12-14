#![cfg(feature = "x509-parser")]

use pki_types::pem::PemObject;
use pki_types::PrivateKeyDer;
use rcgen::{
	BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams, DnType,
	DnValue, Issuer, KeyUsagePurpose, PathLenConstraint, RevocationReason, RevokedCertParams,
	SerialNumber, SigningKey, ECDSA_P384_SHA384,
};
use time::{Duration, OffsetDateTime};
use verify_tests as util;

fn default_params() -> (CertificateParams, Box<dyn SigningKey + Send + Sync>) {
	let (mut params, key_pair, _) = util::default_params();
	// Botan has a sanity check that enforces a maximum expiration date
	params.not_after = rcgen::date_time_ymd(3016, 1, 1);
	(params, key_pair)
}

fn check_cert(cert_der: &[u8], cert: &Certificate) {
	println!("{}", cert.pem());
	check_cert_ca(cert_der, cert, cert_der);
}

fn check_cert_ca(cert_der: &[u8], _cert: &Certificate, ca_der: &[u8]) {
	println!(
		"botan version: {}",
		botan::Version::current().unwrap().string
	);
	let trust_anchor = botan::Certificate::load(ca_der).unwrap();
	let end_entity_cert = botan::Certificate::load(cert_der).unwrap();

	// Set time to Jan 10, 2004
	const REFERENCE_TIME: Option<u64> = Some(0x40_00_00_00);

	// Verify the certificate
	end_entity_cert
		.verify(
			&[],
			&[&trust_anchor],
			None,
			Some("crabs.crabs"),
			REFERENCE_TIME,
		)
		.unwrap();

	// TODO perform a full handshake
}

#[test]
fn test_botan() {
	let (params, key_pair) = default_params();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_256() {
	let (params, _) = default_params();
	let (key_pair, _) = util::provider()
		.generate(&rcgen::ECDSA_P256_SHA256, None)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_384() {
	let (params, _) = default_params();
	let (key_pair, _) = util::provider()
		.generate(&rcgen::ECDSA_P384_SHA384, None)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
#[cfg(feature = "aws_lc_rs")]
fn test_botan_521() {
	let (params, _) = default_params();
	let (key_pair, _) = util::provider()
		.generate(&rcgen::ECDSA_P521_SHA512, None)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_25519() {
	let (params, _) = default_params();
	let (key_pair, _) = util::provider().generate(&rcgen::ED25519, None).unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_25519_v1_given() {
	let (params, _) = default_params();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V1.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_25519_v2_given() {
	let (params, _) = default_params();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::ED25519_TEST_KEY_PAIR_PEM_V2.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_rsa_given() {
	let (params, _) = default_params();
	let key_pair = util::provider()
		.load_private_key(
			&PrivateKeyDer::from_pem_slice(util::RSA_TEST_KEY_PAIR_PEM.as_bytes()).unwrap(),
			None,
		)
		.unwrap();
	let cert = params.self_signed(&key_pair, util::provider()).unwrap();

	// Now verify the certificate.
	check_cert(cert.der(), &cert);
}

#[test]
fn test_botan_separate_ca() {
	let (mut ca_params, ca_key) = default_params();
	ca_params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let ca_cert = ca_params.self_signed(&ca_key, util::provider()).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");
	// Botan has a sanity check that enforces a maximum expiration date
	params.not_after = rcgen::date_time_ymd(3016, 1, 1);

	let (key_pair, _) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let ca = Issuer::new(ca_params, ca_key);
	let cert = params.signed_by(&key_pair, &ca, util::provider()).unwrap();
	check_cert_ca(cert.der(), &cert, ca_cert.der());
}

#[cfg(feature = "x509-parser")]
#[test]
fn test_botan_imported_ca() {
	let (mut params, ca_key) = default_params();
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let ca_cert = params.self_signed(&ca_key, util::provider()).unwrap();
	let ca_cert_der = ca_cert.der();
	let ca = Issuer::from_ca_cert_der(ca_cert.der(), ca_key).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");
	// Botan has a sanity check that enforces a maximum expiration date
	params.not_after = rcgen::date_time_ymd(3016, 1, 1);

	let (key_pair, _) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let cert = params.signed_by(&key_pair, &ca, util::provider()).unwrap();
	check_cert_ca(cert.der(), &cert, ca_cert_der);
}

#[cfg(feature = "x509-parser")]
#[test]
fn test_botan_imported_ca_with_printable_string() {
	let (mut params, imported_ca_key) = default_params();
	params.distinguished_name.push(
		DnType::CountryName,
		DnValue::PrintableString("US".try_into().unwrap()),
	);
	params.basic_constraints = Some(BasicConstraints::Ca(PathLenConstraint::Unconstrained));
	let ca_cert = params
		.self_signed(&imported_ca_key, util::provider())
		.unwrap();
	let ca = Issuer::from_ca_cert_der(ca_cert.der(), imported_ca_key).unwrap();

	let mut params = CertificateParams::new(vec!["crabs.crabs".to_string()]).unwrap();
	params
		.distinguished_name
		.push(DnType::OrganizationName, "Crab widgits SE");
	params
		.distinguished_name
		.push(DnType::CommonName, "Dev domain");
	// Botan has a sanity check that enforces a maximum expiration date
	params.not_after = rcgen::date_time_ymd(3016, 1, 1);
	let (key_pair, _) = util::provider().generate(&ECDSA_P384_SHA384, None).unwrap();
	let cert = params.signed_by(&key_pair, &ca, util::provider()).unwrap();

	check_cert_ca(cert.der(), &cert, ca_cert.der());
}

#[test]
fn test_botan_crl_parse() {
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
	let ca = Issuer::new(issuer, issuer_key);

	// Create an end entity cert issued by the issuer.
	let (mut ee, _, _) = util::default_params();
	ee.basic_constraints = None;
	ee.serial_number = Some(SerialNumber::from(99999));
	// Botan has a sanity check that enforces a maximum expiration date
	ee.not_after = rcgen::date_time_ymd(3016, 1, 1);
	let (ee_key, _) = util::provider().generate(alg, None).unwrap();
	let ee_cert = ee.signed_by(&ee_key, &ca, util::provider()).unwrap();
	let botan_ee = botan::Certificate::load(ee_cert.der()).unwrap();

	// Generate a CRL with the issuer that revokes the EE cert.
	let now = OffsetDateTime::now_utc();
	let mut revoked_certs = RevokedCertParams::new(ee.serial_number.clone().unwrap(), now);
	revoked_certs.reason_code = Some(RevocationReason::KeyCompromise);

	let mut crl = CertificateRevocationListParams::new(
		now,
		now + Duration::weeks(1),
		SerialNumber::from(1234),
		rcgen::KeyIdMethod::Sha256,
	);
	crl.revoked_certs = vec![revoked_certs];

	let crl = crl.signed_by(&ca, util::provider()).unwrap();

	// We should be able to load the CRL in both serializations.
	botan::CRL::load(crl.pem().unwrap().as_ref()).unwrap();
	let crl = botan::CRL::load(crl.der()).unwrap();

	// We should find the EE cert revoked.
	assert!(crl.is_revoked(&botan_ee).unwrap());
}
