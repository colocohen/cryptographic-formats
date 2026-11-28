// Fixed-width big-endian fields and two-byte-length vectors: TLS's
// presentation language (RFC 6962's SCTs) and the TPM 2.0 marshalling of
// Part 2 (TPM2B_* is a UINT16 size and that many bytes) are the same shape.
//
// Moved here from sct.js when tpm.js needed the same reader (DECISIONS 50).
// Neither format shares anything with DER - no tags, no self-describing
// values - and nothing on a DER path should reach for this.
//
// `fail` is the caller's, so an error names the format it came from.

function be_reader(bytes, base, fail) {
  var pos = 0;

  function need(n, what) {
    if (pos + n > bytes.length) {
      fail('truncated',
        'expected ' + n + ' bytes for ' + what + ' at offset ' +
        (base + pos) + ', ' + (bytes.length - pos) + ' remain');
    }
  }

  return {
    u8: function (what) {
      need(1, what);
      return bytes[pos++];
    },

    u16: function (what) {
      need(2, what);
      var v = (bytes[pos] << 8) | bytes[pos + 1];
      pos += 2;
      return v;
    },

    u32: function (what) {
      need(4, what);
      var v = (bytes[pos] * 0x1000000) + (bytes[pos + 1] << 16) +
              (bytes[pos + 2] << 8) + bytes[pos + 3];
      pos += 4;
      return v;
    },

    // ⚠ 64 BITS, AND JAVASCRIPT NUMBERS HOLD 53.
    //
    // Reading it with a shift would silently wrap. Multiplication keeps
    // every bit that matters and the high half is checked rather than
    // assumed; `code` is the caller's name for the refusal (sct.js:
    // 'timestamp-too-large'). A field that may use all 64 bits - a TPM
    // firmwareVersion - is read with bytes(8) instead.
    u64: function (what, code) {
      need(8, what);

      var high = (bytes[pos] * 0x1000000) + (bytes[pos + 1] << 16) +
                 (bytes[pos + 2] << 8) + bytes[pos + 3];
      var low  = (bytes[pos + 4] * 0x1000000) + (bytes[pos + 5] << 16) +
                 (bytes[pos + 6] << 8) + bytes[pos + 7];
      pos += 8;

      if (high > 0x1FFFFF) {
        fail(code || 'too-large',
          what + ' exceeds what a JavaScript number holds exactly');
      }

      return high * 0x100000000 + low;
    },

    bytes: function (n, what) {
      need(n, what);
      var out = bytes.subarray(pos, pos + n);
      pos += n;
      return out;
    },

    // A vector with a two-byte length prefix: every variable-length field in
    // RFC 6962, and every TPM2B_* structure.
    vector16: function (what) {
      var length = this.u16(what + ' length');
      return this.bytes(length, what);
    },

    remaining: function () {
      return bytes.length - pos;
    },

    at: function () {
      return base + pos;
    }
  };
}

export { be_reader };
