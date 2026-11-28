// TPM 2.0 attestation structures, as WebAuthn's `tpm` statement carries them
// (W3C WebAuthn Level 3, 8.3) and ACME's device-attest-01 servers read them
// (step-ca, doTPMAttestationFormat) - DECISIONS 50.
//
//   attStmt = { ver: "2.0", alg, x5c: [AK certificate, ...], sig,
//               certInfo: TPMS_ATTEST, pubArea: TPMT_PUBLIC }
//
// The structures are TPM 2.0 Library, Part 2: Structures. They are not DER:
// fixed-width big-endian fields, and TPM2B_* is a UINT16 size and that many
// bytes - commons/be_reader.js, the reader SCTs use.
//
// ⚠ NOTHING HERE HASHES OR VERIFIES. What has to be checked is said, and
// over which bytes:
//
//   sig        over certInfo exactly as it arrived (`signing_input`), with
//              the AK certificate's key and the statement's alg
//   extraData  the hash of what the attestation binds - WebAuthn:
//              H_alg(authData || clientDataHash); ACME: SHA-256 of the key
//              authorization
//   name       attested.name = nameAlg || H_nameAlg(pubArea) - name_input
//              gives the prefix, the hash and the bytes
//   the key    pubArea's key (public_to_spki) against the credential's or
//              the CSR's
//
// verification_plan lists them for a statement.

import * as SPKI from './spki.js';
import * as X509 from './x509.js';
import * as OID from './oid.js';

import { be_reader } from './commons/be_reader.js';
import { make_fail_here } from './commons/fail.js';
import { to_bytes, hex } from './commons/bytes.js';

var fail = make_fail_here('tpm');

// TPM_GENERATED_VALUE, "\xffTCG": certInfo was made by the TPM itself, not
// supplied to it for signing (Part 2, 6.2).
var TPM_GENERATED = 0xff544347;

// TPM_ST, the attestation types (Part 2, 6.9). Only CERTIFY is read: it is
// the one WebAuthn 8.3 accepts, and each other type has its own shape after
// the common header.
var ST = {
  0x8014: 'nv',
  0x8015: 'command-audit',
  0x8016: 'session-audit',
  0x8017: 'certify',
  0x8018: 'quote',
  0x8019: 'time',
  0x801A: 'creation',
  0x801C: 'nv-digest'
};

// TPM_ALG_ID, the ones that appear in these structures (Part 2, 6.3; TCG
// Algorithm Registry). `hash` is node's digest name.
var ALG = {
  0x0001: { name: 'rsa' },
  0x0004: { name: 'sha1',     hash: 'sha1',     size: 20 },
  0x0006: { name: 'aes' },
  0x0007: { name: 'mgf1' },
  0x0008: { name: 'keyedhash' },
  0x000B: { name: 'sha256',   hash: 'sha256',   size: 32 },
  0x000C: { name: 'sha384',   hash: 'sha384',   size: 48 },
  0x000D: { name: 'sha512',   hash: 'sha512',   size: 64 },
  0x0010: { name: 'null' },
  0x0012: { name: 'sm3_256',  hash: 'sm3',      size: 32 },
  0x0014: { name: 'rsassa' },
  0x0015: { name: 'rsaes' },
  0x0016: { name: 'rsapss' },
  0x0017: { name: 'oaep' },
  0x0018: { name: 'ecdsa' },
  0x0019: { name: 'ecdh' },
  0x001A: { name: 'ecdaa' },
  0x001B: { name: 'sm2' },
  0x001C: { name: 'ecschnorr' },
  0x001D: { name: 'ecmqv' },
  0x0020: { name: 'kdf1_sp800_56a' },
  0x0021: { name: 'kdf2' },
  0x0022: { name: 'kdf1_sp800_108' },
  0x0023: { name: 'ecc' },
  0x0025: { name: 'symcipher' },
  0x0026: { name: 'camellia' },
  0x0027: { name: 'sha3_256', hash: 'sha3-256', size: 32 },
  0x0028: { name: 'sha3_384', hash: 'sha3-384', size: 48 },
  0x0029: { name: 'sha3_512', hash: 'sha3-512', size: 64 },
  0x0043: { name: 'ctr' },
  0x0044: { name: 'ofb' },
  0x0045: { name: 'cbc' },
  0x0046: { name: 'cfb' },
  0x0047: { name: 'ecb' }
};
var ALG_NULL = 0x0010;

// TPM_ECC_CURVE (Part 2, 6.4) to the curve names spki.js knows. BN and SM2
// curves have no SubjectPublicKeyInfo this library writes, and are refused.
var CURVE = {
  0x0001: { name: 'secp192r1', size: 24 },
  0x0002: { name: 'secp224r1', size: 28 },
  0x0003: { name: 'secp256r1', size: 32 },
  0x0004: { name: 'secp384r1', size: 48 },
  0x0005: { name: 'secp521r1', size: 66 }
};
var CURVE_UNSUPPORTED = { 0x0010: 'BN_P256', 0x0011: 'BN_P638', 0x0020: 'SM2_P256' };

// TPMA_OBJECT (Part 2, 8.3), bit by bit. The others are reserved and must be
// clear; a set one is reported, not refused - the key is still the key.
var OBJECT_BITS = {
  fixedTPM:             1,
  stClear:              2,
  fixedParent:          4,
  sensitiveDataOrigin:  5,
  userWithAuth:         6,
  adminWithPolicy:      7,
  noDA:                 10,
  encryptedDuplication: 11,
  restricted:           16,
  decrypt:              17,
  sign:                 18,
  x509sign:             19
};

function alg_of(code, what) {
  var a = ALG[code];
  if (a === undefined) {
    fail('unknown-algorithm', what + ' is TPM_ALG_ID 0x' + code.toString(16) +
      ', which is not one this reader knows');
  }
  return a;
}

function hash_alg(code, what) {
  var a = alg_of(code, what);
  if (a.hash === undefined) {
    fail('not-a-hash', what + ' must be a hash algorithm, and ' + a.name +
      ' is not');
  }
  return a;
}

function done(r, what) {
  if (r.remaining() !== 0) {
    fail('trailing-bytes', r.remaining() + ' byte(s) after the ' + what);
  }
}

// ---------------------------------------------------------------------------
// certInfo: TPMS_ATTEST
// ---------------------------------------------------------------------------

//   TPMS_ATTEST {
//     TPM_GENERATED      magic;
//     TPMI_ST_ATTEST     type;
//     TPM2B_NAME         qualifiedSigner;
//     TPM2B_DATA         extraData;
//     TPMS_CLOCK_INFO    clockInfo;      clock u64, resetCount u32,
//                                        restartCount u32, safe YES_NO
//     UINT64             firmwareVersion;
//     TPMU_ATTEST        attested;       certify: name, qualifiedName
//   }
function attest_from_bytes(input) {
  var bytes = to_bytes(input);
  var r = be_reader(bytes, 0, fail);

  var magic = r.u32('magic');
  if (magic !== TPM_GENERATED) {
    fail('bad-magic', 'certInfo.magic is 0x' + magic.toString(16) + ', not ' +
      'TPM_GENERATED_VALUE (0xff544347): the TPM did not make this structure');
  }

  var type_code = r.u16('type');
  var type = ST[type_code];
  if (type !== 'certify') {
    fail('unsupported-attest-type', 'certInfo.type is ' +
      (type === undefined ? '0x' + type_code.toString(16) : type) +
      '; only TPM_ST_ATTEST_CERTIFY (0x8017) is read - WebAuthn 8.3 ' +
      'requires it');
  }

  var out = {
    magic:            magic,
    type:             type,
    type_code:        type_code,
    qualified_signer: r.vector16('qualifiedSigner'),
    extra_data:       r.vector16('extraData'),
    clock_info:       null,
    firmware_version: null,
    attested:         null,
    signing_input:    bytes
  };

  var clock = r.u64('clockInfo.clock');
  var reset = r.u32('clockInfo.resetCount');
  var restart = r.u32('clockInfo.restartCount');
  var safe = r.u8('clockInfo.safe');
  if (safe > 1) {
    fail('bad-yes-no', 'clockInfo.safe is a TPMI_YES_NO, 0 or 1; got ' + safe);
  }
  out.clock_info = { clock: clock, reset_count: reset, restart_count: restart,
    safe: safe === 1 };

  // All 64 bits are the vendor's to use, so the bytes - and the hex.
  var fw = r.bytes(8, 'firmwareVersion');
  out.firmware_version = { bytes: fw, hex: hex(fw) };

  out.attested = {
    name:           r.vector16('attested.name'),
    qualified_name: r.vector16('attested.qualifiedName')
  };
  done(r, 'TPMS_ATTEST');

  return out;
}

// ---------------------------------------------------------------------------
// pubArea: TPMT_PUBLIC
// ---------------------------------------------------------------------------

//   TPMT_PUBLIC {
//     TPMI_ALG_PUBLIC    type;           rsa or ecc
//     TPMI_ALG_HASH      nameAlg;
//     TPMA_OBJECT        objectAttributes;
//     TPM2B_DIGEST       authPolicy;
//     TPMU_PUBLIC_PARMS  parameters;
//     TPMU_PUBLIC_ID     unique;
//   }
//
//   TPMS_RSA_PARMS { symmetric, scheme, UINT16 keyBits, UINT32 exponent }
//   TPMS_ECC_PARMS { symmetric, scheme, TPMI_ECC_CURVE curveID, kdf }
function public_from_bytes(input) {
  var bytes = to_bytes(input);
  var r = be_reader(bytes, 0, fail);

  var type_code = r.u16('type');
  if (type_code !== 0x0001 && type_code !== 0x0023) {
    fail('unsupported-key-type', 'pubArea.type is ' +
      (ALG[type_code] ? ALG[type_code].name : '0x' + type_code.toString(16)) +
      '; an attested key is rsa or ecc');
  }

  var name_code = r.u16('nameAlg');
  var name_alg = hash_alg(name_code, 'nameAlg');

  var attrs = r.u32('objectAttributes');
  var flags = { value: attrs };
  var known = 0;
  Object.keys(OBJECT_BITS).forEach(function (k) {
    var bit = Math.pow(2, OBJECT_BITS[k]);
    flags[k] = Math.floor(attrs / bit) % 2 === 1;
    known += bit;
  });

  var out = {
    type:              type_code === 0x0001 ? 'rsa' : 'ecc',
    name_alg:          name_alg.name,
    name_alg_code:     name_code,
    object_attributes: flags,
    auth_policy:       r.vector16('authPolicy'),
    parameters:        null,
    unique:            null,
    bytes:             bytes
  };

  var symmetric = sym_def(r);
  var scheme = signing_scheme(r, out.type);

  if (out.type === 'rsa') {
    var key_bits = r.u16('keyBits');
    var exponent = r.u32('exponent');
    out.parameters = {
      symmetric: symmetric,
      scheme:    scheme,
      key_bits:  key_bits,
      // Part 2, 12.2.3.5: zero means the default, 2^16 + 1.
      exponent:  exponent === 0 ? 65537 : exponent
    };
    var n = r.vector16('unique.rsa');
    if (n.length * 8 !== key_bits) {
      fail('bad-key-bits', 'the modulus is ' + n.length * 8 + ' bits and ' +
        'keyBits says ' + key_bits);
    }
    out.unique = { n: n };
  } else {
    var curve_id = r.u16('curveID');
    var curve = CURVE[curve_id];
    if (curve === undefined) {
      fail('unsupported-curve', 'curveID ' + (CURVE_UNSUPPORTED[curve_id] ||
        '0x' + curve_id.toString(16)) + ' has no SubjectPublicKeyInfo here; ' +
        'NIST P-192 to P-521 are read');
    }
    out.parameters = {
      symmetric: symmetric,
      scheme:    scheme,
      curve:     curve.name,
      curve_id:  curve_id,
      kdf:       kdf_scheme(r)
    };
    out.unique = {
      x: coordinate(r.vector16('unique.ecc.x'), curve, 'x'),
      y: coordinate(r.vector16('unique.ecc.y'), curve, 'y')
    };
  }
  done(r, 'TPMT_PUBLIC');

  // Reserved bits: one reading, so a warning (DECISIONS 50).
  var reserved = (attrs & ~known) >>> 0;
  if (reserved !== 0) {
    out.warnings = [{ code: 'reserved-object-attributes',
      detail: 'objectAttributes has reserved bits set: 0x' +
        reserved.toString(16) }];
  }

  return out;
}

// TPMT_SYM_DEF_OBJECT: TPM_ALG_NULL alone, or algorithm, keyBits, mode. An
// attestation key is a signing key and has NULL.
function sym_def(r) {
  var alg = r.u16('symmetric.algorithm');
  if (alg === ALG_NULL) {
    return null;
  }
  return { algorithm: alg_of(alg, 'symmetric.algorithm').name,
    key_bits: r.u16('symmetric.keyBits'),
    mode: alg_of(r.u16('symmetric.mode'), 'symmetric.mode').name };
}

// TPMT_RSA_SCHEME / TPMT_ECC_SCHEME: TPM_ALG_NULL alone, or the scheme and
// its details - a hashAlg for every one but RSAES, which has none, and
// ECDAA, which adds a UINT16 count.
function signing_scheme(r, type) {
  var code = r.u16('scheme');
  if (code === ALG_NULL) {
    return null;
  }
  var scheme = alg_of(code, 'scheme').name;
  var allowed = type === 'rsa'
    ? { rsassa: 1, rsaes: 1, rsapss: 1, oaep: 1 }
    : { ecdsa: 1, ecdh: 1, ecdaa: 1, sm2: 1, ecschnorr: 1, ecmqv: 1 };
  if (allowed[scheme] === undefined) {
    fail('bad-scheme', scheme + ' is not a scheme for an ' + type + ' key');
  }
  if (scheme === 'rsaes') {
    return { scheme: scheme, hash: null };
  }
  var out = { scheme: scheme, hash: hash_alg(r.u16('scheme.hashAlg'),
    'scheme.hashAlg').name };
  if (scheme === 'ecdaa') {
    out.count = r.u16('scheme.count');
  }
  return out;
}

// TPMT_KDF_SCHEME: TPM_ALG_NULL alone, or the KDF and its hashAlg.
function kdf_scheme(r) {
  var code = r.u16('kdf');
  if (code === ALG_NULL) {
    return null;
  }
  return { kdf: alg_of(code, 'kdf').name,
    hash: hash_alg(r.u16('kdf.hashAlg'), 'kdf.hashAlg').name };
}

// An ECC coordinate is a TPM2B, so its length is stated rather than fixed.
// A shorter one is the same number without its leading zeros and is padded
// to the curve's size; a longer one is no point on this curve.
function coordinate(v, curve, what) {
  if (v.length > curve.size) {
    fail('bad-coordinate-length', what + ' is ' + v.length + ' bytes, more ' +
      'than ' + curve.name + '\'s ' + curve.size);
  }
  var out = new Uint8Array(curve.size);
  out.set(v, curve.size - v.length);
  return out;
}

// The key as SubjectPublicKeyInfo DER - what a CSR, a COSE key or node's
// createPublicKey compare with. Writing it is an encoding, not arithmetic.
function public_to_spki(pub) {
  var p = public_of(pub);
  if (p.type === 'rsa') {
    return SPKI.to_der({ algorithm: 'rsaEncryption',
      rsa: { n: p.unique.n, e: exponent_bytes(p.parameters.exponent) } });
  }
  var point = new Uint8Array(1 + p.unique.x.length * 2);
  point[0] = 0x04;
  point.set(p.unique.x, 1);
  point.set(p.unique.y, 1 + p.unique.x.length);
  return SPKI.to_der({ algorithm: 'ecPublicKey', curve: p.parameters.curve,
    point: point });
}

function exponent_bytes(e) {
  return new Uint8Array([Math.floor(e / 0x1000000) % 256,
    (e >>> 16) & 255, (e >>> 8) & 255, e & 255]);
}

// The object's Name (Part 1, 16): nameAlg || H_nameAlg(TPMT_PUBLIC). The
// caller hashes `bytes` with `hash` and puts `prefix` in front; the result
// is what attested.name in certInfo must equal.
function name_input(pub) {
  var p = public_of(pub);
  return {
    hash:   ALG[p.name_alg_code].hash,
    prefix: new Uint8Array([p.name_alg_code >>> 8, p.name_alg_code & 255]),
    bytes:  p.bytes
  };
}

function public_of(pub) {
  if (pub instanceof Uint8Array || Array.isArray(pub)) {
    return public_from_bytes(pub);
  }
  if (!pub || typeof pub !== 'object' || pub.unique === undefined) {
    fail('bad-input', 'expected pubArea bytes or what public_from_bytes ' +
      'returned');
  }
  return pub;
}

// ---------------------------------------------------------------------------
// The statement
// ---------------------------------------------------------------------------

// The `tpm` attStmt as webauthn.from_cbor indexes it, checked for shape
// (W3C 8.3, the syntax): ver "2.0", alg, x5c, sig, certInfo, pubArea. ECDAA
// was removed from WebAuthn Level 3, so x5c is required.
function check_statement(s, fail_) {
  var f = fail_ || fail;
  if (s.ver !== '2.0') {
    f('bad-version', 'a tpm attestation is ver "2.0", got ' +
      JSON.stringify(s.ver));
  }
  if (typeof s.alg !== 'number') {
    f('missing-alg', 'tpm attestation requires an alg in the attStmt');
  }
  if (!Array.isArray(s.x5c) || s.x5c.length === 0) {
    f('missing-certificate', 'tpm attestation requires an x5c chain (ECDAA ' +
      'is not in WebAuthn Level 3)');
  }
  ['sig', 'certInfo', 'pubArea'].forEach(function (k) {
    if (!(s[k] instanceof Uint8Array)) {
      f(k === 'sig' ? 'missing-signature' : 'missing-' + k.toLowerCase(),
        'tpm attestation requires ' + k + ' bytes in the attStmt');
    }
  });
}

// What to verify for a `tpm` statement, and over which bytes. `att` is
// webauthn.from_cbor's object or its att_stmt.
function verification_plan(att) {
  var s = att && att.att_stmt !== undefined ? att.att_stmt : att;
  check_statement(s);
  var cert_info = attest_from_bytes(s.certInfo);
  var pub = public_from_bytes(s.pubArea);
  return {
    algorithm:   s.alg,
    bytes:       cert_info.signing_input,
    signature:   s.sig,
    certificate: s.x5c[0],
    chain:       s.x5c.slice(1),
    cert_info:   cert_info,
    pub_area:    pub,
    name:        name_input(pub),
    also: [
      'extra_data: certInfo.extraData must equal the hash of what this ' +
        'attestation binds - WebAuthn: H_alg(authData || clientDataHash); ' +
        'ACME device-attest-01: SHA-256 of the key authorization',
      'name: certInfo.attested.name must equal prefix || H(bytes), from ' +
        'name_input',
      'key: public_to_spki(pubArea) must be the credential\'s key, or the ' +
        'CSR\'s',
      'certificate: the AK certificate meets W3C 8.3.1 - see ' +
        'check_ak_certificate - and chains to a TPM vendor root'
    ]
  };
}

// ---------------------------------------------------------------------------
// The AK certificate (W3C 8.3.1; TCG EK Credential Profile 3.2.9)
// ---------------------------------------------------------------------------

// The TPM's manufacturer, model and version from the AK certificate's
// subjectAltName directoryName - in one RDN or three, as vendors do both.
// null for a field that is absent.
function ak_device(cert) {
  var san = X509.extension(cert, 'subjectAltName');
  var out = { manufacturer: null, model: null, version: null };
  if (san === null || !Array.isArray(san.parsed)) {
    return out;
  }
  san.parsed.forEach(function (gn) {
    if (gn.type !== 'directory') {
      return;
    }
    [['manufacturer', 'tpmManufacturer'], ['model', 'tpmModel'],
     ['version', 'tpmVersion']].forEach(function (f) {
      var v = X509.name_attribute(gn.value, f[1]);
      if (v.length > 0 && out[f[0]] === null) {
        out[f[0]] = v[0];
      }
    });
  });
  return out;
}

// W3C 8.3.1's requirements, as a list of what is wrong - empty when nothing
// is. Returns rather than throws, like webauthn.check_options: the relying
// party decides.
function check_ak_certificate(cert) {
  var problems = [];
  function problem(code, detail) { problems.push({ code: code, detail: detail }); }

  if (cert.version !== 3) {
    problem('not-v3', 'the AK certificate MUST be version 3');
  }
  if (cert.subject.length !== 0) {
    problem('subject-not-empty', 'the AK certificate\'s subject MUST be empty');
  }

  var san = X509.extension(cert, 'subjectAltName');
  var device = ak_device(cert);
  if (san === null) {
    problem('no-subject-alt-name', 'the AK certificate MUST have a ' +
      'subjectAltName with the TPM\'s manufacturer, model and version');
  } else {
    if (san.critical !== true) {
      problem('san-not-critical', 'with an empty subject, subjectAltName ' +
        'MUST be critical (RFC 5280 4.2.1.6; TCG EK profile 3.2.9)');
    }
    ['manufacturer', 'model', 'version'].forEach(function (k) {
      if (device[k] === null) {
        problem('missing-tpm-' + k, 'subjectAltName has no tcg-at-tpm' +
          k.charAt(0).toUpperCase() + k.slice(1));
      }
    });
  }

  var eku = X509.extension(cert, 'extKeyUsage');
  var aik = OID.to_string(OID.by_name('eku_tcgKpAIKCertificate'));
  if (eku === null || !Array.isArray(eku.parsed) ||
      !eku.parsed.some(function (p) { return p.id === aik; })) {
    problem('no-aik-eku', 'extKeyUsage MUST contain tcg-kp-AIKCertificate ' +
      '(2.23.133.8.3)');
  }

  var bc = X509.extension(cert, 'basicConstraints');
  if (bc === null) {
    problem('no-basic-constraints', 'the AK certificate MUST have ' +
      'basicConstraints with CA false');
  } else if (bc.parsed && bc.parsed.ca === true) {
    problem('ca-true', 'basicConstraints CA MUST be false');
  }

  return problems;
}

export {
  attest_from_bytes,
  public_from_bytes,
  public_to_spki,
  name_input,
  check_statement,
  verification_plan,
  ak_device,
  check_ak_certificate,
  ST,
  ALG,
  CURVE,
  OBJECT_BITS
};
