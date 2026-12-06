"""Throwaway CA + node certificate for the isolated OpenSearch test cluster."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def name(cn, ou):
    return x509.Name([x509.NameAttribute(NameOID.DOMAIN_COMPONENT, "de"), x509.NameAttribute(NameOID.LOCALITY_NAME, "test"), x509.NameAttribute(NameOID.ORGANIZATION_NAME, ou),
                      x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou), x509.NameAttribute(NameOID.COMMON_NAME, cn)])


now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=1)
ck, nk = key(), key()
cn = name("anaveshak test ca", "ca")
ca = (x509.CertificateBuilder().subject_name(cn).issuer_name(cn).public_key(ck.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
      .add_extension(x509.BasicConstraints(True, None), True).add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
      .add_extension(x509.SubjectKeyIdentifier.from_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
node = (x509.CertificateBuilder().subject_name(name("node-0.example.com", "node")).issuer_name(cn).public_key(nk.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=30)).add_extension(x509.SubjectAlternativeName([x509.DNSName("node-0.example.com"), x509.DNSName("localhost")]), False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]), False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
pem = serialization.Encoding.PEM
open("/certs/root-ca.pem", "wb").write(ca.public_bytes(pem))
open("/certs/esnode.pem", "wb").write(node.public_bytes(pem))
open("/certs/esnode-key.pem", "wb").write(nk.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
print("ok")
