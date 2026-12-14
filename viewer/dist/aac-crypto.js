(() => {
  var __defProp = Object.defineProperty;
  var __returnValue = (v) => v;
  function __exportSetter(name, newValue) {
    this[name] = __returnValue.bind(null, newValue);
  }
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, {
        get: all[name],
        enumerable: true,
        configurable: true,
        set: __exportSetter.bind(all, name)
      });
  };
  var __esm = (fn, res) => () => (fn && (res = fn(fn = 0)), res);

  // node_modules/cborg/lib/is.js
  function is(value) {
    if (value === null) {
      return "null";
    }
    if (value === undefined) {
      return "undefined";
    }
    if (value === true || value === false) {
      return "boolean";
    }
    const typeOf = typeof value;
    if (typeOf === "string" || typeOf === "number" || typeOf === "bigint" || typeOf === "symbol") {
      return typeOf;
    }
    if (typeOf === "function") {
      return "Function";
    }
    if (Array.isArray(value)) {
      return "Array";
    }
    if (value instanceof Uint8Array) {
      return "Uint8Array";
    }
    if (value.constructor === Object) {
      return "Object";
    }
    const objectType = getObjectType(value);
    if (objectType) {
      return objectType;
    }
    return "Object";
  }
  function getObjectType(value) {
    const objectTypeName = Object.prototype.toString.call(value).slice(8, -1);
    if (objectTypeNames.includes(objectTypeName)) {
      return objectTypeName;
    }
    return;
  }
  var objectTypeNames;
  var init_is = __esm(() => {
    objectTypeNames = [
      "Object",
      "RegExp",
      "Date",
      "Error",
      "Map",
      "Set",
      "WeakMap",
      "WeakSet",
      "ArrayBuffer",
      "SharedArrayBuffer",
      "DataView",
      "Promise",
      "URL",
      "HTMLElement",
      "Int8Array",
      "Uint8ClampedArray",
      "Int16Array",
      "Uint16Array",
      "Int32Array",
      "Uint32Array",
      "Float32Array",
      "Float64Array",
      "BigInt64Array",
      "BigUint64Array",
      "Tagged"
    ];
  });

  // node_modules/cborg/lib/token.js
  class Type {
    constructor(major, name, terminal) {
      this.major = major;
      this.majorEncoded = major << 5;
      this.name = name;
      this.terminal = terminal;
    }
    toString() {
      return `Type[${this.major}].${this.name}`;
    }
    compare(typ) {
      return this.major < typ.major ? -1 : this.major > typ.major ? 1 : 0;
    }
    static equals(a, b) {
      return a === b || a.major === b.major && a.name === b.name;
    }
  }

  class Token {
    constructor(type, value, encodedLength) {
      this.type = type;
      this.value = value;
      this.encodedLength = encodedLength;
      this.encodedBytes = undefined;
      this.byteValue = undefined;
    }
    toString() {
      return `Token[${this.type}].${this.value}`;
    }
  }
  var init_token = __esm(() => {
    Type.uint = new Type(0, "uint", true);
    Type.negint = new Type(1, "negint", true);
    Type.bytes = new Type(2, "bytes", true);
    Type.string = new Type(3, "string", true);
    Type.array = new Type(4, "array", false);
    Type.map = new Type(5, "map", false);
    Type.tag = new Type(6, "tag", false);
    Type.float = new Type(7, "float", true);
    Type.false = new Type(7, "false", true);
    Type.true = new Type(7, "true", true);
    Type.null = new Type(7, "null", true);
    Type.undefined = new Type(7, "undefined", true);
    Type.break = new Type(7, "break", true);
  });

  // node_modules/cborg/lib/byte-utils.js
  function isBuffer(buf) {
    return useBuffer && globalThis.Buffer.isBuffer(buf);
  }
  function asU8A(buf) {
    if (!(buf instanceof Uint8Array)) {
      return Uint8Array.from(buf);
    }
    return isBuffer(buf) ? new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength) : buf;
  }
  function compare(b1, b2) {
    if (isBuffer(b1) && isBuffer(b2)) {
      return b1.compare(b2);
    }
    for (let i = 0;i < b1.length; i++) {
      if (b1[i] === b2[i]) {
        continue;
      }
      return b1[i] < b2[i] ? -1 : 1;
    }
    return 0;
  }
  function utf8ToBytes(str) {
    const out = [];
    let p = 0;
    for (let i = 0;i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 128) {
        out[p++] = c;
      } else if (c < 2048) {
        out[p++] = c >> 6 | 192;
        out[p++] = c & 63 | 128;
      } else if ((c & 64512) === 55296 && i + 1 < str.length && (str.charCodeAt(i + 1) & 64512) === 56320) {
        c = 65536 + ((c & 1023) << 10) + (str.charCodeAt(++i) & 1023);
        out[p++] = c >> 18 | 240;
        out[p++] = c >> 12 & 63 | 128;
        out[p++] = c >> 6 & 63 | 128;
        out[p++] = c & 63 | 128;
      } else {
        if (c >= 55296 && c <= 57343) {
          c = 65533;
        }
        out[p++] = c >> 12 | 224;
        out[p++] = c >> 6 & 63 | 128;
        out[p++] = c & 63 | 128;
      }
    }
    return out;
  }
  var useBuffer, textEncoder, FROM_STRING_THRESHOLD_BUFFER = 24, FROM_STRING_THRESHOLD_TEXTENCODER = 200, fromString, fromArray = (arr) => {
    return Uint8Array.from(arr);
  }, slice, concat2, alloc;
  var init_byte_utils = __esm(() => {
    useBuffer = globalThis.process && !globalThis.process.browser && globalThis.Buffer && typeof globalThis.Buffer.isBuffer === "function";
    textEncoder = new TextEncoder;
    fromString = useBuffer ? (string) => {
      return string.length >= FROM_STRING_THRESHOLD_BUFFER ? globalThis.Buffer.from(string) : utf8ToBytes(string);
    } : (string) => {
      return string.length >= FROM_STRING_THRESHOLD_TEXTENCODER ? textEncoder.encode(string) : utf8ToBytes(string);
    };
    slice = useBuffer ? (bytes, start, end) => {
      if (isBuffer(bytes)) {
        return new Uint8Array(bytes.subarray(start, end));
      }
      return bytes.slice(start, end);
    } : (bytes, start, end) => {
      return bytes.slice(start, end);
    };
    concat2 = useBuffer ? (chunks, length) => {
      chunks = chunks.map((c) => c instanceof Uint8Array ? c : globalThis.Buffer.from(c));
      return asU8A(globalThis.Buffer.concat(chunks, length));
    } : (chunks, length) => {
      const out = new Uint8Array(length);
      let off = 0;
      for (let b of chunks) {
        if (off + b.length > out.length) {
          b = b.subarray(0, out.length - off);
        }
        out.set(b, off);
        off += b.length;
      }
      return out;
    };
    alloc = useBuffer ? (size) => {
      return globalThis.Buffer.allocUnsafe(size);
    } : (size) => {
      return new Uint8Array(size);
    };
  });

  // node_modules/cborg/lib/bl.js
  class Bl {
    constructor(chunkSize = defaultChunkSize) {
      this.chunkSize = chunkSize;
      this.cursor = 0;
      this.maxCursor = -1;
      this.chunks = [];
      this._initReuseChunk = null;
    }
    reset() {
      this.cursor = 0;
      this.maxCursor = -1;
      if (this.chunks.length) {
        this.chunks = [];
      }
      if (this._initReuseChunk !== null) {
        this.chunks.push(this._initReuseChunk);
        this.maxCursor = this._initReuseChunk.length - 1;
      }
    }
    pushByte(byte) {
      let topChunk = this.chunks[this.chunks.length - 1];
      if (this.cursor > this.maxCursor) {
        topChunk = alloc(this.chunkSize);
        this.chunks.push(topChunk);
        this.maxCursor += topChunk.length;
        if (this._initReuseChunk === null) {
          this._initReuseChunk = topChunk;
        }
      }
      const chunkPos = topChunk.length - (this.maxCursor - this.cursor) - 1;
      topChunk[chunkPos] = byte;
      this.cursor++;
    }
    push(bytes) {
      let topChunk = this.chunks[this.chunks.length - 1];
      const newMax = this.cursor + bytes.length;
      if (newMax <= this.maxCursor + 1) {
        const chunkPos = topChunk.length - (this.maxCursor - this.cursor) - 1;
        topChunk.set(bytes, chunkPos);
      } else {
        if (topChunk) {
          const chunkPos = topChunk.length - (this.maxCursor - this.cursor) - 1;
          if (chunkPos < topChunk.length) {
            this.chunks[this.chunks.length - 1] = topChunk.subarray(0, chunkPos);
            this.maxCursor = this.cursor - 1;
          }
        }
        if (bytes.length < 64 && bytes.length < this.chunkSize) {
          topChunk = alloc(this.chunkSize);
          this.chunks.push(topChunk);
          this.maxCursor += topChunk.length;
          if (this._initReuseChunk === null) {
            this._initReuseChunk = topChunk;
          }
          topChunk.set(bytes, 0);
        } else {
          this.chunks.push(bytes);
          this.maxCursor += bytes.length;
        }
      }
      this.cursor += bytes.length;
    }
    toBytes(reset = false) {
      let byts;
      if (this.chunks.length === 1) {
        const chunk = this.chunks[0];
        if (reset && this.cursor > chunk.length / 2) {
          byts = this.cursor === chunk.length ? chunk : chunk.subarray(0, this.cursor);
          this._initReuseChunk = null;
          this.chunks = [];
        } else {
          byts = slice(chunk, 0, this.cursor);
        }
      } else {
        byts = concat2(this.chunks, this.cursor);
      }
      if (reset) {
        this.reset();
      }
      return byts;
    }
  }

  class U8Bl {
    constructor(dest) {
      this.dest = dest;
      this.cursor = 0;
      this.chunks = [dest];
    }
    reset() {
      this.cursor = 0;
    }
    pushByte(byte) {
      if (this.cursor >= this.dest.length) {
        throw new Error("write out of bounds, destination buffer is too small");
      }
      this.dest[this.cursor++] = byte;
    }
    push(bytes) {
      if (this.cursor + bytes.length > this.dest.length) {
        throw new Error("write out of bounds, destination buffer is too small");
      }
      this.dest.set(bytes, this.cursor);
      this.cursor += bytes.length;
    }
    toBytes(reset = false) {
      const byts = this.dest.subarray(0, this.cursor);
      if (reset) {
        this.reset();
      }
      return byts;
    }
  }
  var defaultChunkSize = 256;
  var init_bl = __esm(() => {
    init_byte_utils();
  });

  // node_modules/cborg/lib/common.js
  function assertEnoughData(data, pos, need) {
    if (data.length - pos < need) {
      throw new Error(`${decodeErrPrefix} not enough data for type`);
    }
  }
  var decodeErrPrefix = "CBOR decode error:", encodeErrPrefix = "CBOR encode error:", uintMinorPrefixBytes;
  var init_common = __esm(() => {
    uintMinorPrefixBytes = [];
    uintMinorPrefixBytes[23] = 1;
    uintMinorPrefixBytes[24] = 2;
    uintMinorPrefixBytes[25] = 3;
    uintMinorPrefixBytes[26] = 5;
    uintMinorPrefixBytes[27] = 9;
  });

  // node_modules/cborg/lib/0uint.js
  function readUint8(data, offset, options) {
    assertEnoughData(data, offset, 1);
    const value = data[offset];
    if (options.strict === true && value < uintBoundaries[0]) {
      throw new Error(`${decodeErrPrefix} integer encoded in more bytes than necessary (strict decode)`);
    }
    return value;
  }
  function readUint16(data, offset, options) {
    assertEnoughData(data, offset, 2);
    const value = data[offset] << 8 | data[offset + 1];
    if (options.strict === true && value < uintBoundaries[1]) {
      throw new Error(`${decodeErrPrefix} integer encoded in more bytes than necessary (strict decode)`);
    }
    return value;
  }
  function readUint32(data, offset, options) {
    assertEnoughData(data, offset, 4);
    const value = data[offset] * 16777216 + (data[offset + 1] << 16) + (data[offset + 2] << 8) + data[offset + 3];
    if (options.strict === true && value < uintBoundaries[2]) {
      throw new Error(`${decodeErrPrefix} integer encoded in more bytes than necessary (strict decode)`);
    }
    return value;
  }
  function readUint64(data, offset, options) {
    assertEnoughData(data, offset, 8);
    const hi = data[offset] * 16777216 + (data[offset + 1] << 16) + (data[offset + 2] << 8) + data[offset + 3];
    const lo = data[offset + 4] * 16777216 + (data[offset + 5] << 16) + (data[offset + 6] << 8) + data[offset + 7];
    const value = (BigInt(hi) << BigInt(32)) + BigInt(lo);
    if (options.strict === true && value < uintBoundaries[3]) {
      throw new Error(`${decodeErrPrefix} integer encoded in more bytes than necessary (strict decode)`);
    }
    if (value <= Number.MAX_SAFE_INTEGER) {
      return Number(value);
    }
    if (options.allowBigInt === true) {
      return value;
    }
    throw new Error(`${decodeErrPrefix} integers outside of the safe integer range are not supported`);
  }
  function decodeUint8(data, pos, _minor, options) {
    return new Token(Type.uint, readUint8(data, pos + 1, options), 2);
  }
  function decodeUint16(data, pos, _minor, options) {
    return new Token(Type.uint, readUint16(data, pos + 1, options), 3);
  }
  function decodeUint32(data, pos, _minor, options) {
    return new Token(Type.uint, readUint32(data, pos + 1, options), 5);
  }
  function decodeUint64(data, pos, _minor, options) {
    return new Token(Type.uint, readUint64(data, pos + 1, options), 9);
  }
  function encodeUint(writer, token) {
    return encodeUintValue(writer, 0, token.value);
  }
  function encodeUintValue(writer, major, uint) {
    if (uint < uintBoundaries[0]) {
      const nuint = Number(uint);
      writer.pushByte(major | nuint);
    } else if (uint < uintBoundaries[1]) {
      const nuint = Number(uint);
      writer.push([major | 24, nuint]);
    } else if (uint < uintBoundaries[2]) {
      const nuint = Number(uint);
      writer.push([major | 25, nuint >>> 8, nuint & 255]);
    } else if (uint < uintBoundaries[3]) {
      const nuint = Number(uint);
      writer.push([major | 26, nuint >>> 24 & 255, nuint >>> 16 & 255, nuint >>> 8 & 255, nuint & 255]);
    } else {
      const buint = BigInt(uint);
      if (buint < uintBoundaries[4]) {
        const set = [major | 27, 0, 0, 0, 0, 0, 0, 0];
        let lo = Number(buint & BigInt(4294967295));
        let hi = Number(buint >> BigInt(32) & BigInt(4294967295));
        set[8] = lo & 255;
        lo = lo >> 8;
        set[7] = lo & 255;
        lo = lo >> 8;
        set[6] = lo & 255;
        lo = lo >> 8;
        set[5] = lo & 255;
        set[4] = hi & 255;
        hi = hi >> 8;
        set[3] = hi & 255;
        hi = hi >> 8;
        set[2] = hi & 255;
        hi = hi >> 8;
        set[1] = hi & 255;
        writer.push(set);
      } else {
        throw new Error(`${decodeErrPrefix} encountered BigInt larger than allowable range`);
      }
    }
  }
  var uintBoundaries;
  var init_0uint = __esm(() => {
    init_token();
    init_common();
    uintBoundaries = [24, 256, 65536, 4294967296, BigInt("18446744073709551616")];
    encodeUint.encodedSize = function encodedSize(token) {
      return encodeUintValue.encodedSize(token.value);
    };
    encodeUintValue.encodedSize = function encodedSize2(uint) {
      if (uint < uintBoundaries[0]) {
        return 1;
      }
      if (uint < uintBoundaries[1]) {
        return 2;
      }
      if (uint < uintBoundaries[2]) {
        return 3;
      }
      if (uint < uintBoundaries[3]) {
        return 5;
      }
      return 9;
    };
    encodeUint.compareTokens = function compareTokens(tok1, tok2) {
      return tok1.value < tok2.value ? -1 : tok1.value > tok2.value ? 1 : 0;
    };
  });

  // node_modules/cborg/lib/1negint.js
  function decodeNegint8(data, pos, _minor, options) {
    return new Token(Type.negint, -1 - readUint8(data, pos + 1, options), 2);
  }
  function decodeNegint16(data, pos, _minor, options) {
    return new Token(Type.negint, -1 - readUint16(data, pos + 1, options), 3);
  }
  function decodeNegint32(data, pos, _minor, options) {
    return new Token(Type.negint, -1 - readUint32(data, pos + 1, options), 5);
  }
  function decodeNegint64(data, pos, _minor, options) {
    const int = readUint64(data, pos + 1, options);
    if (typeof int !== "bigint") {
      const value = -1 - int;
      if (value >= Number.MIN_SAFE_INTEGER) {
        return new Token(Type.negint, value, 9);
      }
    }
    if (options.allowBigInt !== true) {
      throw new Error(`${decodeErrPrefix} integers outside of the safe integer range are not supported`);
    }
    return new Token(Type.negint, neg1b - BigInt(int), 9);
  }
  function encodeNegint(writer, token) {
    const negint = token.value;
    const unsigned = typeof negint === "bigint" ? negint * neg1b - pos1b : negint * -1 - 1;
    encodeUintValue(writer, token.type.majorEncoded, unsigned);
  }
  var neg1b, pos1b;
  var init_1negint = __esm(() => {
    init_token();
    init_0uint();
    init_common();
    neg1b = BigInt(-1);
    pos1b = BigInt(1);
    encodeNegint.encodedSize = function encodedSize3(token) {
      const negint = token.value;
      const unsigned = typeof negint === "bigint" ? negint * neg1b - pos1b : negint * -1 - 1;
      if (unsigned < uintBoundaries[0]) {
        return 1;
      }
      if (unsigned < uintBoundaries[1]) {
        return 2;
      }
      if (unsigned < uintBoundaries[2]) {
        return 3;
      }
      if (unsigned < uintBoundaries[3]) {
        return 5;
      }
      return 9;
    };
    encodeNegint.compareTokens = function compareTokens2(tok1, tok2) {
      return tok1.value < tok2.value ? 1 : tok1.value > tok2.value ? -1 : 0;
    };
  });

  // node_modules/cborg/lib/2bytes.js
  function toToken(data, pos, prefix, length) {
    assertEnoughData(data, pos, prefix + length);
    const buf = data.slice(pos + prefix, pos + prefix + length);
    return new Token(Type.bytes, buf, prefix + length);
  }
  function decodeBytesCompact(data, pos, minor, _options) {
    return toToken(data, pos, 1, minor);
  }
  function decodeBytes8(data, pos, _minor, options) {
    return toToken(data, pos, 2, readUint8(data, pos + 1, options));
  }
  function decodeBytes16(data, pos, _minor, options) {
    return toToken(data, pos, 3, readUint16(data, pos + 1, options));
  }
  function decodeBytes32(data, pos, _minor, options) {
    return toToken(data, pos, 5, readUint32(data, pos + 1, options));
  }
  function decodeBytes64(data, pos, _minor, options) {
    const l = readUint64(data, pos + 1, options);
    if (typeof l === "bigint") {
      throw new Error(`${decodeErrPrefix} 64-bit integer bytes lengths not supported`);
    }
    return toToken(data, pos, 9, l);
  }
  function tokenBytes(token) {
    if (token.encodedBytes === undefined) {
      token.encodedBytes = Type.equals(token.type, Type.string) ? fromString(token.value) : token.value;
    }
    return token.encodedBytes;
  }
  function encodeBytes(writer, token) {
    const bytes = tokenBytes(token);
    encodeUintValue(writer, token.type.majorEncoded, bytes.length);
    writer.push(bytes);
  }
  function compareBytes(b1, b2) {
    return b1.length < b2.length ? -1 : b1.length > b2.length ? 1 : compare(b1, b2);
  }
  var init_2bytes = __esm(() => {
    init_token();
    init_common();
    init_0uint();
    init_byte_utils();
    encodeBytes.encodedSize = function encodedSize4(token) {
      const bytes = tokenBytes(token);
      return encodeUintValue.encodedSize(bytes.length) + bytes.length;
    };
    encodeBytes.compareTokens = function compareTokens3(tok1, tok2) {
      return compareBytes(tokenBytes(tok1), tokenBytes(tok2));
    };
  });

  // node_modules/cborg/lib/3string.js
  function toStr(bytes, start, end) {
    const len = end - start;
    if (len < ASCII_THRESHOLD) {
      let str = "";
      for (let i = start;i < end; i++) {
        const c = bytes[i];
        if (c & 128) {
          return textDecoder.decode(bytes.subarray(start, end));
        }
        str += String.fromCharCode(c);
      }
      return str;
    }
    return textDecoder.decode(bytes.subarray(start, end));
  }
  function toToken2(data, pos, prefix, length, options) {
    const totLength = prefix + length;
    assertEnoughData(data, pos, totLength);
    const tok = new Token(Type.string, toStr(data, pos + prefix, pos + totLength), totLength);
    if (options.retainStringBytes === true) {
      tok.byteValue = data.slice(pos + prefix, pos + totLength);
    }
    return tok;
  }
  function decodeStringCompact(data, pos, minor, options) {
    return toToken2(data, pos, 1, minor, options);
  }
  function decodeString8(data, pos, _minor, options) {
    return toToken2(data, pos, 2, readUint8(data, pos + 1, options), options);
  }
  function decodeString16(data, pos, _minor, options) {
    return toToken2(data, pos, 3, readUint16(data, pos + 1, options), options);
  }
  function decodeString32(data, pos, _minor, options) {
    return toToken2(data, pos, 5, readUint32(data, pos + 1, options), options);
  }
  function decodeString64(data, pos, _minor, options) {
    const l = readUint64(data, pos + 1, options);
    if (typeof l === "bigint") {
      throw new Error(`${decodeErrPrefix} 64-bit integer string lengths not supported`);
    }
    return toToken2(data, pos, 9, l, options);
  }
  var textDecoder, ASCII_THRESHOLD = 32, encodeString;
  var init_3string = __esm(() => {
    init_token();
    init_common();
    init_0uint();
    init_2bytes();
    textDecoder = new TextDecoder;
    encodeString = encodeBytes;
  });

  // node_modules/cborg/lib/4array.js
  function toToken3(_data, _pos, prefix, length) {
    return new Token(Type.array, length, prefix);
  }
  function decodeArrayCompact(data, pos, minor, _options) {
    return toToken3(data, pos, 1, minor);
  }
  function decodeArray8(data, pos, _minor, options) {
    return toToken3(data, pos, 2, readUint8(data, pos + 1, options));
  }
  function decodeArray16(data, pos, _minor, options) {
    return toToken3(data, pos, 3, readUint16(data, pos + 1, options));
  }
  function decodeArray32(data, pos, _minor, options) {
    return toToken3(data, pos, 5, readUint32(data, pos + 1, options));
  }
  function decodeArray64(data, pos, _minor, options) {
    const l = readUint64(data, pos + 1, options);
    if (typeof l === "bigint") {
      throw new Error(`${decodeErrPrefix} 64-bit integer array lengths not supported`);
    }
    return toToken3(data, pos, 9, l);
  }
  function decodeArrayIndefinite(data, pos, _minor, options) {
    if (options.allowIndefinite === false) {
      throw new Error(`${decodeErrPrefix} indefinite length items not allowed`);
    }
    return toToken3(data, pos, 1, Infinity);
  }
  function encodeArray(writer, token) {
    encodeUintValue(writer, Type.array.majorEncoded, token.value);
  }
  var init_4array = __esm(() => {
    init_token();
    init_0uint();
    init_common();
    encodeArray.compareTokens = encodeUint.compareTokens;
    encodeArray.encodedSize = function encodedSize5(token) {
      return encodeUintValue.encodedSize(token.value);
    };
  });

  // node_modules/cborg/lib/5map.js
  function toToken4(_data, _pos, prefix, length) {
    return new Token(Type.map, length, prefix);
  }
  function decodeMapCompact(data, pos, minor, _options) {
    return toToken4(data, pos, 1, minor);
  }
  function decodeMap8(data, pos, _minor, options) {
    return toToken4(data, pos, 2, readUint8(data, pos + 1, options));
  }
  function decodeMap16(data, pos, _minor, options) {
    return toToken4(data, pos, 3, readUint16(data, pos + 1, options));
  }
  function decodeMap32(data, pos, _minor, options) {
    return toToken4(data, pos, 5, readUint32(data, pos + 1, options));
  }
  function decodeMap64(data, pos, _minor, options) {
    const l = readUint64(data, pos + 1, options);
    if (typeof l === "bigint") {
      throw new Error(`${decodeErrPrefix} 64-bit integer map lengths not supported`);
    }
    return toToken4(data, pos, 9, l);
  }
  function decodeMapIndefinite(data, pos, _minor, options) {
    if (options.allowIndefinite === false) {
      throw new Error(`${decodeErrPrefix} indefinite length items not allowed`);
    }
    return toToken4(data, pos, 1, Infinity);
  }
  function encodeMap(writer, token) {
    encodeUintValue(writer, Type.map.majorEncoded, token.value);
  }
  var init_5map = __esm(() => {
    init_token();
    init_0uint();
    init_common();
    encodeMap.compareTokens = encodeUint.compareTokens;
    encodeMap.encodedSize = function encodedSize6(token) {
      return encodeUintValue.encodedSize(token.value);
    };
  });

  // node_modules/cborg/lib/6tag.js
  function decodeTagCompact(_data, _pos, minor, _options) {
    return new Token(Type.tag, minor, 1);
  }
  function decodeTag8(data, pos, _minor, options) {
    return new Token(Type.tag, readUint8(data, pos + 1, options), 2);
  }
  function decodeTag16(data, pos, _minor, options) {
    return new Token(Type.tag, readUint16(data, pos + 1, options), 3);
  }
  function decodeTag32(data, pos, _minor, options) {
    return new Token(Type.tag, readUint32(data, pos + 1, options), 5);
  }
  function decodeTag64(data, pos, _minor, options) {
    return new Token(Type.tag, readUint64(data, pos + 1, options), 9);
  }
  function encodeTag(writer, token) {
    encodeUintValue(writer, Type.tag.majorEncoded, token.value);
  }
  var init_6tag = __esm(() => {
    init_token();
    init_0uint();
    encodeTag.compareTokens = encodeUint.compareTokens;
    encodeTag.encodedSize = function encodedSize7(token) {
      return encodeUintValue.encodedSize(token.value);
    };
  });

  // node_modules/cborg/lib/7float.js
  function decodeUndefined(_data, _pos, _minor, options) {
    if (options.allowUndefined === false) {
      throw new Error(`${decodeErrPrefix} undefined values are not supported`);
    } else if (options.coerceUndefinedToNull === true) {
      return new Token(Type.null, null, 1);
    }
    return new Token(Type.undefined, undefined, 1);
  }
  function decodeBreak(_data, _pos, _minor, options) {
    if (options.allowIndefinite === false) {
      throw new Error(`${decodeErrPrefix} indefinite length items not allowed`);
    }
    return new Token(Type.break, undefined, 1);
  }
  function createToken(value, bytes, options) {
    if (options) {
      if (options.allowNaN === false && Number.isNaN(value)) {
        throw new Error(`${decodeErrPrefix} NaN values are not supported`);
      }
      if (options.allowInfinity === false && (value === Infinity || value === -Infinity)) {
        throw new Error(`${decodeErrPrefix} Infinity values are not supported`);
      }
    }
    return new Token(Type.float, value, bytes);
  }
  function decodeFloat16(data, pos, _minor, options) {
    return createToken(readFloat16(data, pos + 1), 3, options);
  }
  function decodeFloat32(data, pos, _minor, options) {
    return createToken(readFloat32(data, pos + 1), 5, options);
  }
  function decodeFloat64(data, pos, _minor, options) {
    return createToken(readFloat64(data, pos + 1), 9, options);
  }
  function encodeFloat(writer, token, options) {
    const float = token.value;
    if (float === false) {
      writer.pushByte(Type.float.majorEncoded | MINOR_FALSE);
    } else if (float === true) {
      writer.pushByte(Type.float.majorEncoded | MINOR_TRUE);
    } else if (float === null) {
      writer.pushByte(Type.float.majorEncoded | MINOR_NULL);
    } else if (float === undefined) {
      writer.pushByte(Type.float.majorEncoded | MINOR_UNDEFINED);
    } else {
      let decoded;
      let success = false;
      if (!options || options.float64 !== true) {
        encodeFloat16(float);
        decoded = readFloat16(ui8a, 1);
        if (float === decoded || Number.isNaN(float)) {
          ui8a[0] = 249;
          writer.push(ui8a.slice(0, 3));
          success = true;
        } else {
          encodeFloat32(float);
          decoded = readFloat32(ui8a, 1);
          if (float === decoded) {
            ui8a[0] = 250;
            writer.push(ui8a.slice(0, 5));
            success = true;
          }
        }
      }
      if (!success) {
        encodeFloat64(float);
        decoded = readFloat64(ui8a, 1);
        ui8a[0] = 251;
        writer.push(ui8a.slice(0, 9));
      }
    }
  }
  function encodeFloat16(inp) {
    if (inp === Infinity) {
      dataView.setUint16(0, 31744, false);
    } else if (inp === -Infinity) {
      dataView.setUint16(0, 64512, false);
    } else if (Number.isNaN(inp)) {
      dataView.setUint16(0, 32256, false);
    } else {
      dataView.setFloat32(0, inp);
      const valu32 = dataView.getUint32(0);
      const exponent = (valu32 & 2139095040) >> 23;
      const mantissa = valu32 & 8388607;
      if (exponent === 255) {
        dataView.setUint16(0, 31744, false);
      } else if (exponent === 0) {
        dataView.setUint16(0, (valu32 & 2147483648) >> 16 | mantissa >> 13, false);
      } else {
        const logicalExponent = exponent - 127;
        if (logicalExponent < -24) {
          dataView.setUint16(0, 0);
        } else if (logicalExponent < -14) {
          dataView.setUint16(0, (valu32 & 2147483648) >> 16 | 1 << 24 + logicalExponent, false);
        } else {
          dataView.setUint16(0, (valu32 & 2147483648) >> 16 | logicalExponent + 15 << 10 | mantissa >> 13, false);
        }
      }
    }
  }
  function readFloat16(ui8a2, pos) {
    if (ui8a2.length - pos < 2) {
      throw new Error(`${decodeErrPrefix} not enough data for float16`);
    }
    const half = (ui8a2[pos] << 8) + ui8a2[pos + 1];
    if (half === 31744) {
      return Infinity;
    }
    if (half === 64512) {
      return -Infinity;
    }
    if (half === 32256) {
      return NaN;
    }
    const exp = half >> 10 & 31;
    const mant = half & 1023;
    let val;
    if (exp === 0) {
      val = mant * 2 ** -24;
    } else if (exp !== 31) {
      val = (mant + 1024) * 2 ** (exp - 25);
    } else {
      val = mant === 0 ? Infinity : NaN;
    }
    return half & 32768 ? -val : val;
  }
  function encodeFloat32(inp) {
    dataView.setFloat32(0, inp, false);
  }
  function readFloat32(ui8a2, pos) {
    if (ui8a2.length - pos < 4) {
      throw new Error(`${decodeErrPrefix} not enough data for float32`);
    }
    const offset = (ui8a2.byteOffset || 0) + pos;
    return new DataView(ui8a2.buffer, offset, 4).getFloat32(0, false);
  }
  function encodeFloat64(inp) {
    dataView.setFloat64(0, inp, false);
  }
  function readFloat64(ui8a2, pos) {
    if (ui8a2.length - pos < 8) {
      throw new Error(`${decodeErrPrefix} not enough data for float64`);
    }
    const offset = (ui8a2.byteOffset || 0) + pos;
    return new DataView(ui8a2.buffer, offset, 8).getFloat64(0, false);
  }
  function encodeMajorSevenBytes(token, float64) {
    const float = token.value;
    if (float === false) {
      return Uint8Array.of(Type.float.majorEncoded | MINOR_FALSE);
    }
    if (float === true) {
      return Uint8Array.of(Type.float.majorEncoded | MINOR_TRUE);
    }
    if (float === null) {
      return Uint8Array.of(Type.float.majorEncoded | MINOR_NULL);
    }
    if (float === undefined) {
      return Uint8Array.of(Type.float.majorEncoded | MINOR_UNDEFINED);
    }
    if (!float64) {
      encodeFloat16(float);
      if (float === readFloat16(ui8a, 1) || Number.isNaN(float)) {
        ui8a[0] = 249;
        return ui8a.slice(0, 3);
      }
      encodeFloat32(float);
      if (float === readFloat32(ui8a, 1)) {
        ui8a[0] = 250;
        return ui8a.slice(0, 5);
      }
    }
    encodeFloat64(float);
    ui8a[0] = 251;
    return ui8a.slice(0, 9);
  }
  function majorSevenBytes(token, options) {
    const tokenEx = token;
    const float64 = options?.float64 === true;
    const cached = float64 ? tokenEx._keyBytesFloat64 : tokenEx._keyBytes;
    if (cached !== undefined) {
      return cached;
    }
    const bytes = encodeMajorSevenBytes(token, float64);
    if (float64) {
      tokenEx._keyBytesFloat64 = bytes;
    } else {
      tokenEx._keyBytes = bytes;
    }
    return bytes;
  }
  var MINOR_FALSE = 20, MINOR_TRUE = 21, MINOR_NULL = 22, MINOR_UNDEFINED = 23, buffer, dataView, ui8a;
  var init_7float = __esm(() => {
    init_token();
    init_common();
    init_byte_utils();
    encodeFloat.encodedSize = function encodedSize8(token, options) {
      const float = token.value;
      if (float === false || float === true || float === null || float === undefined) {
        return 1;
      }
      if (!options || options.float64 !== true) {
        encodeFloat16(float);
        let decoded = readFloat16(ui8a, 1);
        if (float === decoded || Number.isNaN(float)) {
          return 3;
        }
        encodeFloat32(float);
        decoded = readFloat32(ui8a, 1);
        if (float === decoded) {
          return 5;
        }
      }
      return 9;
    };
    buffer = new ArrayBuffer(9);
    dataView = new DataView(buffer, 1);
    ui8a = new Uint8Array(buffer, 0);
    encodeFloat.compareTokens = function compareTokens4(tok1, tok2, options) {
      const b1 = majorSevenBytes(tok1, options);
      const b2 = majorSevenBytes(tok2, options);
      if (b1.length !== b2.length) {
        return b1.length < b2.length ? -1 : 1;
      }
      return compare(b1, b2);
    };
  });

  // node_modules/cborg/lib/jump.js
  function invalidMinor(data, pos, minor) {
    throw new Error(`${decodeErrPrefix} encountered invalid minor (${minor}) for major ${data[pos] >>> 5}`);
  }
  function errorer(msg) {
    return () => {
      throw new Error(`${decodeErrPrefix} ${msg}`);
    };
  }
  function quickEncodeToken(token) {
    switch (token.type) {
      case Type.false:
        return fromArray([244]);
      case Type.true:
        return fromArray([245]);
      case Type.null:
        return fromArray([246]);
      case Type.bytes:
        if (!token.value.length) {
          return fromArray([64]);
        }
        return;
      case Type.string:
        if (token.value === "") {
          return fromArray([96]);
        }
        return;
      case Type.array:
        if (token.value === 0) {
          return fromArray([128]);
        }
        return;
      case Type.map:
        if (token.value === 0) {
          return fromArray([160]);
        }
        return;
      case Type.uint:
        if (token.value < 24) {
          return fromArray([Number(token.value)]);
        }
        return;
      case Type.negint:
        if (token.value >= -24) {
          return fromArray([31 - Number(token.value)]);
        }
    }
  }
  var jump, quick;
  var init_jump = __esm(() => {
    init_token();
    init_0uint();
    init_1negint();
    init_2bytes();
    init_3string();
    init_4array();
    init_5map();
    init_6tag();
    init_7float();
    init_common();
    init_byte_utils();
    jump = [];
    for (let i = 0;i <= 23; i++) {
      jump[i] = invalidMinor;
    }
    jump[24] = decodeUint8;
    jump[25] = decodeUint16;
    jump[26] = decodeUint32;
    jump[27] = decodeUint64;
    jump[28] = invalidMinor;
    jump[29] = invalidMinor;
    jump[30] = invalidMinor;
    jump[31] = invalidMinor;
    for (let i = 32;i <= 55; i++) {
      jump[i] = invalidMinor;
    }
    jump[56] = decodeNegint8;
    jump[57] = decodeNegint16;
    jump[58] = decodeNegint32;
    jump[59] = decodeNegint64;
    jump[60] = invalidMinor;
    jump[61] = invalidMinor;
    jump[62] = invalidMinor;
    jump[63] = invalidMinor;
    for (let i = 64;i <= 87; i++) {
      jump[i] = decodeBytesCompact;
    }
    jump[88] = decodeBytes8;
    jump[89] = decodeBytes16;
    jump[90] = decodeBytes32;
    jump[91] = decodeBytes64;
    jump[92] = invalidMinor;
    jump[93] = invalidMinor;
    jump[94] = invalidMinor;
    jump[95] = errorer("indefinite length bytes/strings are not supported");
    for (let i = 96;i <= 119; i++) {
      jump[i] = decodeStringCompact;
    }
    jump[120] = decodeString8;
    jump[121] = decodeString16;
    jump[122] = decodeString32;
    jump[123] = decodeString64;
    jump[124] = invalidMinor;
    jump[125] = invalidMinor;
    jump[126] = invalidMinor;
    jump[127] = errorer("indefinite length bytes/strings are not supported");
    for (let i = 128;i <= 151; i++) {
      jump[i] = decodeArrayCompact;
    }
    jump[152] = decodeArray8;
    jump[153] = decodeArray16;
    jump[154] = decodeArray32;
    jump[155] = decodeArray64;
    jump[156] = invalidMinor;
    jump[157] = invalidMinor;
    jump[158] = invalidMinor;
    jump[159] = decodeArrayIndefinite;
    for (let i = 160;i <= 183; i++) {
      jump[i] = decodeMapCompact;
    }
    jump[184] = decodeMap8;
    jump[185] = decodeMap16;
    jump[186] = decodeMap32;
    jump[187] = decodeMap64;
    jump[188] = invalidMinor;
    jump[189] = invalidMinor;
    jump[190] = invalidMinor;
    jump[191] = decodeMapIndefinite;
    for (let i = 192;i <= 215; i++) {
      jump[i] = decodeTagCompact;
    }
    jump[216] = decodeTag8;
    jump[217] = decodeTag16;
    jump[218] = decodeTag32;
    jump[219] = decodeTag64;
    jump[220] = invalidMinor;
    jump[221] = invalidMinor;
    jump[222] = invalidMinor;
    jump[223] = invalidMinor;
    for (let i = 224;i <= 243; i++) {
      jump[i] = errorer("simple values are not supported");
    }
    jump[244] = invalidMinor;
    jump[245] = invalidMinor;
    jump[246] = invalidMinor;
    jump[247] = decodeUndefined;
    jump[248] = errorer("simple values are not supported");
    jump[249] = decodeFloat16;
    jump[250] = decodeFloat32;
    jump[251] = decodeFloat64;
    jump[252] = invalidMinor;
    jump[253] = invalidMinor;
    jump[254] = invalidMinor;
    jump[255] = decodeBreak;
    quick = [];
    for (let i = 0;i < 24; i++) {
      quick[i] = new Token(Type.uint, i, 1);
    }
    for (let i = -1;i >= -24; i--) {
      quick[31 - i] = new Token(Type.negint, i, 1);
    }
    quick[64] = new Token(Type.bytes, new Uint8Array(0), 1);
    quick[96] = new Token(Type.string, "", 1);
    quick[128] = new Token(Type.array, 0, 1);
    quick[160] = new Token(Type.map, 0, 1);
    quick[244] = new Token(Type.false, false, 1);
    quick[245] = new Token(Type.true, true, 1);
    quick[246] = new Token(Type.null, null, 1);
  });

  // node_modules/cborg/lib/encode.js
  function makeCborEncoders() {
    const encoders = [];
    encoders[Type.uint.major] = encodeUint;
    encoders[Type.negint.major] = encodeNegint;
    encoders[Type.bytes.major] = encodeBytes;
    encoders[Type.string.major] = encodeString;
    encoders[Type.array.major] = encodeArray;
    encoders[Type.map.major] = encodeMap;
    encoders[Type.tag.major] = encodeTag;
    encoders[Type.float.major] = encodeFloat;
    return encoders;
  }

  class Ref {
    constructor(obj, parent) {
      this.obj = obj;
      this.parent = parent;
    }
    includes(obj) {
      let p = this;
      do {
        if (p.obj === obj) {
          return true;
        }
      } while (p = p.parent);
      return false;
    }
    static createCheck(stack, obj) {
      if (stack && stack.includes(obj)) {
        throw new Error(`${encodeErrPrefix} object contains circular references`);
      }
      return new Ref(obj, stack);
    }
  }
  function objectToTokens(obj, options = {}, refStack) {
    const typ = is(obj);
    const customTypeEncoder = options && options.typeEncoders && options.typeEncoders[typ] || typeEncoders[typ];
    if (typeof customTypeEncoder === "function") {
      const tokens = customTypeEncoder(obj, typ, options, refStack);
      if (tokens != null) {
        return tokens;
      }
    }
    const typeEncoder = typeEncoders[typ];
    if (!typeEncoder) {
      throw new Error(`${encodeErrPrefix} unsupported type: ${typ}`);
    }
    return typeEncoder(obj, typ, options, refStack);
  }
  function sortMapEntries(entries, options) {
    const mapSorter = options.mapSorter;
    if (mapSorter) {
      entries.sort((e1, e2) => mapSorter(e1, e2, options));
    }
  }
  function mapSorter(e1, e2, options) {
    const keyToken1 = Array.isArray(e1[0]) ? e1[0][0] : e1[0];
    const keyToken2 = Array.isArray(e2[0]) ? e2[0][0] : e2[0];
    if (keyToken1.type.major !== keyToken2.type.major) {
      return keyToken1.type.compare(keyToken2.type);
    }
    const major = keyToken1.type.major;
    const tcmp = cborEncoders[major].compareTokens(keyToken1, keyToken2, options);
    if (tcmp === 0) {
      console.warn("WARNING: complex key types used, CBOR key sorting guarantees are gone");
    }
    return tcmp;
  }
  function rfc8949MapSorter(e1, e2) {
    if (e1[0] instanceof Token && e2[0] instanceof Token) {
      const t1 = e1[0];
      const t2 = e2[0];
      if (!t1._keyBytes) {
        t1._keyBytes = encodeRfc8949(t1.value);
      }
      if (!t2._keyBytes) {
        t2._keyBytes = encodeRfc8949(t2.value);
      }
      return compare(t1._keyBytes, t2._keyBytes);
    }
    throw new Error("rfc8949MapSorter: complex key types are not supported yet");
  }
  function encodeRfc8949(data) {
    return encodeCustom(data, cborEncoders, rfc8949EncodeOptions);
  }
  function tokensToEncoded(writer, tokens, encoders, options) {
    if (Array.isArray(tokens)) {
      for (const token of tokens) {
        tokensToEncoded(writer, token, encoders, options);
      }
    } else {
      encoders[tokens.type.major](writer, tokens, options);
    }
  }
  function directEncodeUintValue(writer, major, uint) {
    if (uint < 24) {
      writer.pushByte(major | Number(uint));
    } else {
      encodeUintValue(writer, major, uint);
    }
  }
  function canDirectEncode(options) {
    return options.addBreakTokens !== true;
  }
  function directEncodeMap(writer, data, typ, options, refStack) {
    const isMap = typ === "Map";
    const keys = isMap ? data.keys() : Object.keys(data);
    const maxLength = isMap ? data.size : keys.length;
    if (!maxLength) {
      writer.pushByte(MAJOR_MAP);
      return;
    }
    refStack = Ref.createCheck(refStack, data);
    const skipUndefined = !isMap && options.ignoreUndefinedProperties;
    const entries = new Array(maxLength);
    let length = 0;
    for (const key of keys) {
      const value = isMap ? data.get(key) : data[key];
      if (skipUndefined && value === undefined) {
        continue;
      }
      entries[length++] = [objectToTokens(key, options, refStack), value];
    }
    if (length === 0) {
      writer.pushByte(MAJOR_MAP);
      return;
    }
    if (length < maxLength) {
      entries.length = length;
    }
    entries.sort((e1, e2) => mapSorter(e1, e2, options));
    directEncodeUintValue(writer, MAJOR_MAP, length);
    for (const [key, value] of entries) {
      tokensToEncoded(writer, key, cborEncoders, options);
      directEncode(writer, value, options, refStack);
    }
  }
  function directEncode(writer, data, options, refStack) {
    const typ = is(data);
    const customEncoder = options.typeEncoders && options.typeEncoders[typ];
    if (customEncoder) {
      const tokens = customEncoder(data, typ, options, refStack);
      if (tokens != null) {
        tokensToEncoded(writer, tokens, cborEncoders, options);
        return;
      }
    }
    switch (typ) {
      case "null":
        writer.pushByte(SIMPLE_NULL);
        return;
      case "undefined":
        writer.pushByte(SIMPLE_UNDEFINED);
        return;
      case "boolean":
        writer.pushByte(data ? SIMPLE_TRUE : SIMPLE_FALSE);
        return;
      case "number":
        if (!Number.isInteger(data) || !Number.isSafeInteger(data)) {
          encodeFloat(writer, new Token(Type.float, data), options);
        } else if (data >= 0) {
          directEncodeUintValue(writer, MAJOR_UINT, data);
        } else {
          directEncodeUintValue(writer, MAJOR_NEGINT, data * -1 - 1);
        }
        return;
      case "bigint":
        if (data >= BigInt(0)) {
          directEncodeUintValue(writer, MAJOR_UINT, data);
        } else {
          directEncodeUintValue(writer, MAJOR_NEGINT, data * neg1b2 - pos1b2);
        }
        return;
      case "string": {
        const bytes = fromString(data);
        directEncodeUintValue(writer, MAJOR_STRING, bytes.length);
        writer.push(bytes);
        return;
      }
      case "Uint8Array":
        directEncodeUintValue(writer, MAJOR_BYTES, data.length);
        writer.push(data);
        return;
      case "Array":
        if (!data.length) {
          writer.pushByte(MAJOR_ARRAY);
          return;
        }
        refStack = Ref.createCheck(refStack, data);
        directEncodeUintValue(writer, MAJOR_ARRAY, data.length);
        for (const elem of data) {
          directEncode(writer, elem, options, refStack);
        }
        return;
      case "Object":
      case "Map":
        if (options.mapSorter === mapSorter) {
          directEncodeMap(writer, data, typ, options, refStack);
        } else {
          const tokens = typeEncoders.Object(data, typ, options, refStack);
          tokensToEncoded(writer, tokens, cborEncoders, options);
        }
        return;
      default: {
        const typeEncoder = typeEncoders[typ];
        if (!typeEncoder) {
          throw new Error(`${encodeErrPrefix} unsupported type: ${typ}`);
        }
        const tokens = typeEncoder(data, typ, options, refStack);
        tokensToEncoded(writer, tokens, cborEncoders, options);
      }
    }
  }
  function encodeCustom(data, encoders, options, destination) {
    const hasDest = destination instanceof Uint8Array;
    let writeTo = hasDest ? new U8Bl(destination) : defaultWriter;
    const tokens = objectToTokens(data, options);
    if (!Array.isArray(tokens) && options.quickEncodeToken) {
      const quickBytes = options.quickEncodeToken(tokens);
      if (quickBytes) {
        if (hasDest) {
          writeTo.push(quickBytes);
          return writeTo.toBytes();
        }
        return quickBytes;
      }
      const encoder3 = encoders[tokens.type.major];
      if (encoder3.encodedSize) {
        const size = encoder3.encodedSize(tokens, options);
        if (!hasDest) {
          writeTo = new Bl(size);
        }
        encoder3(writeTo, tokens, options);
        if (writeTo.chunks.length !== 1) {
          throw new Error(`Unexpected error: pre-calculated length for ${tokens} was wrong`);
        }
        return hasDest ? writeTo.toBytes() : asU8A(writeTo.chunks[0]);
      }
    }
    writeTo.reset();
    tokensToEncoded(writeTo, tokens, encoders, options);
    return writeTo.toBytes(true);
  }
  function encode(data, options) {
    options = Object.assign({}, defaultEncodeOptions, options);
    if (canDirectEncode(options)) {
      defaultWriter.reset();
      directEncode(defaultWriter, data, options, undefined);
      return defaultWriter.toBytes(true);
    }
    return encodeCustom(data, cborEncoders, options);
  }
  var defaultEncodeOptions, rfc8949EncodeOptions, cborEncoders, defaultWriter, simpleTokens, typeEncoders, MAJOR_UINT, MAJOR_NEGINT, MAJOR_BYTES, MAJOR_STRING, MAJOR_ARRAY, MAJOR_MAP, SIMPLE_FALSE, SIMPLE_TRUE, SIMPLE_NULL, SIMPLE_UNDEFINED, neg1b2, pos1b2;
  var init_encode = __esm(() => {
    init_is();
    init_token();
    init_bl();
    init_common();
    init_jump();
    init_byte_utils();
    init_0uint();
    init_1negint();
    init_2bytes();
    init_3string();
    init_4array();
    init_5map();
    init_6tag();
    init_7float();
    defaultEncodeOptions = {
      float64: false,
      mapSorter,
      quickEncodeToken
    };
    rfc8949EncodeOptions = Object.freeze({
      mapSorter: rfc8949MapSorter,
      quickEncodeToken
    });
    cborEncoders = makeCborEncoders();
    defaultWriter = new Bl;
    simpleTokens = {
      null: new Token(Type.null, null),
      undefined: new Token(Type.undefined, undefined),
      true: new Token(Type.true, true),
      false: new Token(Type.false, false),
      emptyArray: new Token(Type.array, 0),
      emptyMap: new Token(Type.map, 0)
    };
    typeEncoders = {
      number(obj, _typ, _options, _refStack) {
        if (!Number.isInteger(obj) || !Number.isSafeInteger(obj)) {
          return new Token(Type.float, obj);
        } else if (obj >= 0) {
          return new Token(Type.uint, obj);
        } else {
          return new Token(Type.negint, obj);
        }
      },
      bigint(obj, _typ, _options, _refStack) {
        if (obj >= BigInt(0)) {
          return new Token(Type.uint, obj);
        } else {
          return new Token(Type.negint, obj);
        }
      },
      Uint8Array(obj, _typ, _options, _refStack) {
        return new Token(Type.bytes, obj);
      },
      string(obj, _typ, _options, _refStack) {
        return new Token(Type.string, obj);
      },
      boolean(obj, _typ, _options, _refStack) {
        return obj ? simpleTokens.true : simpleTokens.false;
      },
      null(_obj, _typ, _options, _refStack) {
        return simpleTokens.null;
      },
      undefined(_obj, _typ, _options, _refStack) {
        return simpleTokens.undefined;
      },
      ArrayBuffer(obj, _typ, _options, _refStack) {
        return new Token(Type.bytes, new Uint8Array(obj));
      },
      DataView(obj, _typ, _options, _refStack) {
        return new Token(Type.bytes, new Uint8Array(obj.buffer, obj.byteOffset, obj.byteLength));
      },
      Array(obj, _typ, options, refStack) {
        if (!obj.length) {
          if (options.addBreakTokens === true) {
            return [simpleTokens.emptyArray, new Token(Type.break)];
          }
          return simpleTokens.emptyArray;
        }
        refStack = Ref.createCheck(refStack, obj);
        const entries = [];
        let i = 0;
        for (const e of obj) {
          entries[i++] = objectToTokens(e, options, refStack);
        }
        if (options.addBreakTokens) {
          return [new Token(Type.array, obj.length), entries, new Token(Type.break)];
        }
        return [new Token(Type.array, obj.length), entries];
      },
      Object(obj, typ, options, refStack) {
        const isMap = typ !== "Object";
        const keys = isMap ? obj.keys() : Object.keys(obj);
        const maxLength = isMap ? obj.size : keys.length;
        let entries;
        if (maxLength) {
          entries = new Array(maxLength);
          refStack = Ref.createCheck(refStack, obj);
          const skipUndefined = !isMap && options.ignoreUndefinedProperties;
          let i = 0;
          for (const key of keys) {
            const value = isMap ? obj.get(key) : obj[key];
            if (skipUndefined && value === undefined) {
              continue;
            }
            entries[i++] = [
              objectToTokens(key, options, refStack),
              objectToTokens(value, options, refStack)
            ];
          }
          if (i < maxLength) {
            entries.length = i;
          }
        }
        if (!entries?.length) {
          if (options.addBreakTokens === true) {
            return [simpleTokens.emptyMap, new Token(Type.break)];
          }
          return simpleTokens.emptyMap;
        }
        sortMapEntries(entries, options);
        if (options.addBreakTokens) {
          return [new Token(Type.map, entries.length), entries, new Token(Type.break)];
        }
        return [new Token(Type.map, entries.length), entries];
      },
      Tagged(obj, _typ, options, refStack) {
        return [
          new Token(Type.tag, obj.tag),
          objectToTokens(obj.value, options, refStack)
        ];
      }
    };
    typeEncoders.Map = typeEncoders.Object;
    typeEncoders.Buffer = typeEncoders.Uint8Array;
    for (const typ of "Uint8Clamped Uint16 Uint32 Int8 Int16 Int32 BigUint64 BigInt64 Float32 Float64".split(" ")) {
      typeEncoders[`${typ}Array`] = typeEncoders.DataView;
    }
    MAJOR_UINT = Type.uint.majorEncoded;
    MAJOR_NEGINT = Type.negint.majorEncoded;
    MAJOR_BYTES = Type.bytes.majorEncoded;
    MAJOR_STRING = Type.string.majorEncoded;
    MAJOR_ARRAY = Type.array.majorEncoded;
    MAJOR_MAP = Type.map.majorEncoded;
    SIMPLE_FALSE = Type.float.majorEncoded | MINOR_FALSE;
    SIMPLE_TRUE = Type.float.majorEncoded | MINOR_TRUE;
    SIMPLE_NULL = Type.float.majorEncoded | MINOR_NULL;
    SIMPLE_UNDEFINED = Type.float.majorEncoded | MINOR_UNDEFINED;
    neg1b2 = BigInt(-1);
    pos1b2 = BigInt(1);
  });

  // node_modules/cborg/lib/decode.js
  class Tokeniser {
    constructor(data, options = {}) {
      this._pos = 0;
      this.data = data;
      this.options = options;
    }
    pos() {
      return this._pos;
    }
    done() {
      return this._pos >= this.data.length;
    }
    next() {
      const byt = this.data[this._pos];
      let token = quick[byt];
      if (token === undefined) {
        const decoder = jump[byt];
        if (!decoder) {
          throw new Error(`${decodeErrPrefix} no decoder for major type ${byt >>> 5} (byte 0x${byt.toString(16).padStart(2, "0")})`);
        }
        const minor = byt & 31;
        token = decoder(this.data, this._pos, minor, this.options);
      }
      this._pos += token.encodedLength;
      return token;
    }
  }
  function tokenToArray(token, tokeniser, options) {
    const arr = [];
    for (let i = 0;i < token.value; i++) {
      const value = tokensToObject(tokeniser, options);
      if (value === BREAK) {
        if (token.value === Infinity) {
          break;
        }
        throw new Error(`${decodeErrPrefix} got unexpected break to lengthed array`);
      }
      if (value === DONE) {
        throw new Error(`${decodeErrPrefix} found array but not enough entries (got ${i}, expected ${token.value})`);
      }
      arr[i] = value;
    }
    return arr;
  }
  function tokenToMap(token, tokeniser, options) {
    const useMaps = options.useMaps === true;
    const rejectDuplicateMapKeys = options.rejectDuplicateMapKeys === true;
    const obj = useMaps ? undefined : {};
    const m = useMaps ? new Map : undefined;
    for (let i = 0;i < token.value; i++) {
      const key = tokensToObject(tokeniser, options);
      if (key === BREAK) {
        if (token.value === Infinity) {
          break;
        }
        throw new Error(`${decodeErrPrefix} got unexpected break to lengthed map`);
      }
      if (key === DONE) {
        throw new Error(`${decodeErrPrefix} found map but not enough entries (got ${i} [no key], expected ${token.value})`);
      }
      if (!useMaps && typeof key !== "string") {
        throw new Error(`${decodeErrPrefix} non-string keys not supported (got ${typeof key})`);
      }
      if (rejectDuplicateMapKeys) {
        if (useMaps && m.has(key) || !useMaps && Object.hasOwn(obj, key)) {
          throw new Error(`${decodeErrPrefix} found repeat map key "${key}"`);
        }
      }
      const value = tokensToObject(tokeniser, options);
      if (value === DONE) {
        throw new Error(`${decodeErrPrefix} found map but not enough entries (got ${i} [no value], expected ${token.value})`);
      }
      if (useMaps) {
        m.set(key, value);
      } else if (key === "__proto__") {
        Object.defineProperty(obj, key, { value, configurable: true, enumerable: true, writable: true });
      } else {
        obj[key] = value;
      }
    }
    return useMaps ? m : obj;
  }
  function* tokenToMapEntries(token, tokeniser, options) {
    for (let i = 0;i < token.value; i++) {
      const key = tokensToObject(tokeniser, options);
      if (key === BREAK) {
        if (token.value === Infinity) {
          break;
        }
        throw new Error(`${decodeErrPrefix} got unexpected break to lengthed map`);
      }
      if (key === DONE) {
        throw new Error(`${decodeErrPrefix} found map but not enough entries (got ${i} [no key], expected ${token.value})`);
      }
      const value = tokensToObject(tokeniser, options);
      if (value === DONE) {
        throw new Error(`${decodeErrPrefix} found map but not enough entries (got ${i} [no value], expected ${token.value})`);
      }
      yield [key, value];
    }
  }
  function createTagDecodeControl(tokeniser, options) {
    const decode = function() {
      if (decode._called) {
        throw new Error(`${decodeErrPrefix} tag decode() may only be called once`);
      }
      decode._called = true;
      const value = tokensToObject(tokeniser, options);
      if (value === DONE) {
        throw new Error(`${decodeErrPrefix} tag content missing`);
      }
      if (value === BREAK) {
        throw new Error(`${decodeErrPrefix} got unexpected break in tag content`);
      }
      return value;
    };
    decode.entries = function() {
      if (decode._called) {
        throw new Error(`${decodeErrPrefix} tag decode() may only be called once`);
      }
      decode._called = true;
      const token = tokeniser.next();
      if (!Type.equals(token.type, Type.map)) {
        throw new Error(`${decodeErrPrefix} entries() requires map content, got ${token.type.name}`);
      }
      const entries = [];
      for (const entry of tokenToMapEntries(token, tokeniser, options)) {
        entries.push(entry);
      }
      return entries;
    };
    decode._called = false;
    return decode;
  }
  function tokensToObject(tokeniser, options) {
    if (tokeniser.done()) {
      return DONE;
    }
    const token = tokeniser.next();
    if (Type.equals(token.type, Type.break)) {
      return BREAK;
    }
    if (token.type.terminal) {
      return token.value;
    }
    if (Type.equals(token.type, Type.array)) {
      return tokenToArray(token, tokeniser, options);
    }
    if (Type.equals(token.type, Type.map)) {
      return tokenToMap(token, tokeniser, options);
    }
    if (Type.equals(token.type, Type.tag)) {
      if (options.tags && typeof options.tags[token.value] === "function") {
        const decodeControl = createTagDecodeControl(tokeniser, options);
        const result = options.tags[token.value](decodeControl);
        if (!decodeControl._called) {
          throw new Error(`${decodeErrPrefix} tag decoder must call decode() or entries()`);
        }
        return result;
      }
      throw new Error(`${decodeErrPrefix} tag not supported (${token.value})`);
    }
    throw new Error("unsupported");
  }
  function decodeFirst(data, options) {
    if (!(data instanceof Uint8Array)) {
      throw new Error(`${decodeErrPrefix} data to decode must be a Uint8Array`);
    }
    options = Object.assign({}, defaultDecodeOptions, options);
    const u8aData = asU8A(data);
    const tokeniser = options.tokenizer || new Tokeniser(u8aData, options);
    const decoded = tokensToObject(tokeniser, options);
    if (decoded === DONE) {
      throw new Error(`${decodeErrPrefix} did not find any content to decode`);
    }
    if (decoded === BREAK) {
      throw new Error(`${decodeErrPrefix} got unexpected break`);
    }
    return [decoded, data.subarray(tokeniser.pos())];
  }
  function decode(data, options) {
    const [decoded, remainder] = decodeFirst(data, options);
    if (remainder.length > 0) {
      throw new Error(`${decodeErrPrefix} too many terminals, data makes no sense`);
    }
    return decoded;
  }
  var defaultDecodeOptions, DONE, BREAK;
  var init_decode = __esm(() => {
    init_common();
    init_token();
    init_jump();
    init_byte_utils();
    defaultDecodeOptions = {
      strict: false,
      allowIndefinite: true,
      allowUndefined: true,
      allowBigInt: true
    };
    DONE = Symbol.for("DONE");
    BREAK = Symbol.for("BREAK");
  });

  // node_modules/cborg/lib/tagged.js
  class Tagged {
    constructor(tag, value) {
      if (typeof tag !== "number" || !Number.isInteger(tag) || tag < 0) {
        throw new TypeError("Tagged: tag must be a non-negative integer");
      }
      this.tag = tag;
      this.value = value;
    }
    static decoder(tag) {
      return (decode2) => new Tagged(tag, decode2());
    }
    static preserve(...tagNumbers) {
      const tags = {};
      for (const tag of tagNumbers) {
        tags[tag] = Tagged.decoder(tag);
      }
      return tags;
    }
  }
  var init_tagged = __esm(() => {
    Object.defineProperty(Tagged.prototype, Symbol.toStringTag, {
      value: "Tagged"
    });
  });

  // node_modules/cborg/cborg.js
  var init_cborg = __esm(() => {
    init_encode();
    init_decode();
    init_tagged();
    init_token();
  });

  // node_modules/@action-state-group/cll/dist/chunk-JR35ZH2C.js
  function shape(leaves) {
    const meta = [], peaks = [], positions = [];
    for (let i = 0;i < leaves; i += 1) {
      let p = meta.length;
      meta.push({ height: 0 });
      positions.push(p);
      while (peaks.length && meta[peaks.at(-1)].height === meta[p].height) {
        const l = peaks.pop(), q = meta.length;
        meta.push({ height: meta[p].height + 1, left: l, right: p });
        meta[l].parent = q;
        meta[p].parent = q;
        p = q;
      }
      peaks.push(p);
    }
    return { meta, peaks, leaves: positions };
  }
  function path(s, nodes, start) {
    const r = [];
    let p = start;
    while (s.meta[p].parent !== undefined) {
      const q = s.meta[p].parent, m = s.meta[q];
      r.push(Uint8Array.from(nodes[m.left === p ? m.right : m.left]));
      p = q;
    }
    return r;
  }
  function heightAt(pos) {
    let pos1 = pos + 1, h = 0;
    while (2 ** (h + 1) - 1 < pos1)
      h += 1;
    while (h > 0) {
      if (pos1 === 2 ** (h + 1) - 1)
        return h;
      const leftSize = 2 ** h - 1;
      if (pos1 > leftSize)
        pos1 -= leftSize;
      h -= 1;
    }
    return 0;
  }
  function nodeCount(leaves) {
    let bits = 0;
    for (let n = leaves;n > 0; n = Math.floor(n / 2))
      bits += n & 1;
    return 2 * leaves - bits;
  }
  function peakPositions(size) {
    const result = [];
    let remaining = size, offset = 0, prevHeight = Number.POSITIVE_INFINITY;
    while (remaining > 0) {
      let h = 0;
      while (2 ** (h + 2) - 1 <= remaining)
        h += 1;
      if (h >= prevHeight)
        break;
      const mountain = 2 ** (h + 1) - 1;
      offset += mountain;
      result.push(offset - 1);
      remaining -= mountain;
      prevHeight = h;
    }
    return result;
  }
  function findContainingPeak(pos, peaks) {
    for (let i = 0;i < peaks.length; i += 1) {
      const peakPos = peaks[i], mountain = 2 ** (heightAt(peakPos) + 1) - 1;
      if (peakPos - mountain + 1 <= pos && pos <= peakPos)
        return i;
    }
    return -1;
  }
  function locatePath(rootPos, height, target) {
    const topDown = [];
    let curRoot = rootPos, curHeight = height;
    while (curHeight > 0 && curRoot !== target) {
      const leftChild = curRoot - (2 ** curHeight - 1) - 1, rightChild = curRoot - 1;
      if (target <= leftChild) {
        topDown.push({ targetIsRight: false, parent: curRoot });
        curRoot = leftChild;
      } else {
        topDown.push({ targetIsRight: true, parent: curRoot });
        curRoot = rightChild;
      }
      curHeight -= 1;
    }
    topDown.reverse();
    return topDown;
  }
  function leafCount(size) {
    if (size < 0n || size > BigInt(Number.MAX_SAFE_INTEGER))
      return;
    const count = (n) => 2n * n - BigInt(n.toString(2).replaceAll("0", "").length);
    let lo = 0n, hi = size + 1n;
    while (lo <= hi) {
      const n = lo + hi >> 1n, c = count(n);
      if (c === size)
        return n;
      if (c < size)
        lo = n + 1n;
      else
        hi = n - 1n;
    }
    return;
  }
  async function rootFromPeaks(hash, peaks) {
    if (!peaks.length)
      return new Uint8Array(32);
    let root = Uint8Array.from(peaks.at(-1));
    for (let i = peaks.length - 2;i >= 0; i -= 1)
      root = await hash(root, peaks[i]);
    return root;
  }
  function commitmentObject(peaks) {
    if (peaks.some((x) => !ok(x)))
      throw new TypeError("MMR peaks must be 32 bytes");
    return encode(peaks, rfc8949EncodeOptions);
  }
  async function inclusionProof(tree, leafIndex, size = tree.size) {
    const leaves = leafCount(size);
    if (leaves === undefined || size > tree.size || leafIndex < 0n || leafIndex >= leaves)
      throw new RangeError("invalid MMR inclusion proof request");
    const s = shape(Number(leaves)), leaf = s.leaves[Number(leafIndex)];
    let p = leaf;
    while (s.meta[p].parent !== undefined)
      p = s.meta[p].parent;
    const peak = s.peaks.indexOf(p), nodes = tree.nodes();
    return {
      v: 1,
      kind: "inclusion",
      size: Number(size),
      leaf_index: Number(leafIndex),
      witness: path(s, nodes, leaf).map(toHex),
      peaks_left: s.peaks.slice(0, peak).map((x) => toHex(nodes[x])),
      peaks_right: s.peaks.slice(peak + 1).map((x) => toHex(nodes[x]))
    };
  }
  async function consistencyProof(tree, sizeA, sizeB = tree.size) {
    const a = leafCount(sizeA), b = leafCount(sizeB);
    if (a === undefined || b === undefined || sizeB < sizeA || sizeB > tree.size)
      throw new RangeError("invalid MMR consistency proof request");
    const old = shape(Number(a)), next = shape(Number(b)), nodes = tree.nodes();
    return {
      v: 1,
      kind: "consistency",
      size_a: Number(sizeA),
      size_b: Number(sizeB),
      old_peaks: old.peaks.map((x) => toHex(nodes[x])),
      witness: old.peaks.map((x) => path(next, nodes, x).map(toHex)),
      new_peaks: next.peaks.map((x) => toHex(nodes[x]))
    };
  }
  async function verifyInclusionValue(hash, root, size, leafIndex, value, proof) {
    const leaves = leafCount(size);
    if (!ok(root) || !ok(value) || leaves === undefined || size >= MAX_MMR_SIZE || leafIndex < 0n || leafIndex >= leaves || proof.some((x) => !ok(x)))
      return false;
    const peaks = peakPositions(Number(size)), leafPos = nodeCount(Number(leafIndex)), peakIndex = findContainingPeak(leafPos, peaks);
    if (peakIndex < 0)
      return false;
    const peakPos = peaks[peakIndex], steps = locatePath(peakPos, heightAt(peakPos), leafPos);
    let v = await hash(Uint8Array.of(0), value), i = 0;
    for (const step of steps) {
      const x = proof[i++];
      if (!x)
        return false;
      v = step.targetIsRight ? await parent(hash, x, v, step.parent) : await parent(hash, v, x, step.parent);
    }
    if (peakIndex < peaks.length - 1) {
      const right = proof[i++];
      if (!right)
        return false;
      v = await hash(right, v);
    }
    for (let left = peakIndex - 1;left >= 0; left -= 1) {
      const item = proof[i++];
      if (!item)
        return false;
      v = await hash(v, item);
    }
    return i === proof.length && same(v, root);
  }
  async function verifyHexInclusion(hash, root, size, leafIndex, identity, proof) {
    const value = hex(identity);
    return value !== undefined && verifyInclusionValue(hash, root, size, leafIndex, value, proof);
  }
  async function verifyConsistency(hash, oldRoot, newRoot, proof) {
    const a = leafCount(proof.oldSize), b = leafCount(proof.newSize);
    if (!a || b === undefined || proof.oldSize > proof.newSize || proof.newSize >= MAX_MMR_SIZE || proof.witness.length !== proof.oldPeaks.length || proof.oldPeaks.some((x) => !ok(x)) || proof.newPeaks.some((x) => !ok(x)))
      return false;
    if (!same(await rootFromPeaks(hash, proof.oldPeaks), oldRoot) || !same(await rootFromPeaks(hash, proof.newPeaks), newRoot))
      return false;
    const oldPositions = peakPositions(Number(proof.oldSize)), newPositions = peakPositions(Number(proof.newSize));
    if (proof.oldPeaks.length !== oldPositions.length || proof.newPeaks.length !== newPositions.length)
      return false;
    for (let j = 0;j < oldPositions.length; j += 1) {
      const containing = findContainingPeak(oldPositions[j], newPositions);
      if (containing < 0)
        return false;
      const newPeak = newPositions[containing], steps = locatePath(newPeak, heightAt(newPeak), oldPositions[j]);
      if (steps.length !== proof.witness[j].length)
        return false;
      let v = proof.oldPeaks[j], k = 0;
      for (const step of steps) {
        const x = proof.witness[j][k++];
        if (!x || !ok(x))
          return false;
        v = step.targetIsRight ? await parent(hash, x, v, step.parent) : await parent(hash, v, x, step.parent);
      }
      if (!same(v, proof.newPeaks[containing]))
        return false;
    }
    return true;
  }
  function rangeWitnesses(nodes, pos, height, leafStart, lo, hi, out) {
    const span = 2 ** height, leafEnd = leafStart + span - 1;
    if (leafEnd < lo || leafStart > hi) {
      out.push(toHex(nodes[pos]));
      return;
    }
    if (leafStart >= lo && leafEnd <= hi)
      return;
    const half = 2 ** (height - 1);
    rangeWitnesses(nodes, pos - span, height - 1, leafStart, lo, hi, out);
    rangeWitnesses(nodes, pos - 1, height - 1, leafStart + half, lo, hi, out);
  }
  async function rangeProof(tree, fromIndex, toIndex, size = tree.size) {
    const leaves = leafCount(size);
    if (leaves === undefined || size > tree.size || fromIndex < 0n || toIndex < fromIndex || toIndex >= leaves)
      throw new RangeError("invalid MMR range proof request");
    const s = shape(Number(leaves)), nodes = tree.nodes(), lo = Number(fromIndex), hi = Number(toIndex), witness = [];
    let leafStart = 0;
    for (const p of s.peaks) {
      const h = s.meta[p].height;
      rangeWitnesses(nodes, p, h, leafStart, lo, hi, witness);
      leafStart += 2 ** h;
    }
    return {
      v: 1,
      kind: "range",
      size: Number(size),
      from_index: lo,
      to_index: hi,
      witness
    };
  }
  async function verifyRange(hash, root, size, fromIndex, toIndex, bodyDigests, proof) {
    try {
      if (!ok(root))
        return false;
      if (proof === undefined || proof === null || proof.v !== 1 || proof.kind !== "range")
        return false;
      if (proof.size !== Number(size) || proof.from_index !== Number(fromIndex) || proof.to_index !== Number(toIndex))
        return false;
      if (size < 0n || size >= MAX_MMR_SIZE || fromIndex < 0n || toIndex < fromIndex)
        return false;
      if (!Array.isArray(proof.witness) || !Array.isArray(bodyDigests))
        return false;
      if (BigInt(bodyDigests.length) !== toIndex - fromIndex + 1n)
        return false;
      const leaves = leafCount(size);
      if (leaves === undefined || toIndex >= leaves)
        return false;
      if (bodyDigests.some((d) => !ok(d)))
        return false;
      const witnessBytes = [];
      for (const w of proof.witness) {
        const b = hex(w);
        if (!b)
          return false;
        witnessBytes.push(b);
      }
      const peaks = peakPositions(Number(size)), lo = Number(fromIndex), hi = Number(toIndex), cursor = { index: 0 };
      const reconstruct = async (pos, height, leafStart2) => {
        const span = 2 ** height, leafEnd = leafStart2 + span - 1;
        if (leafEnd < lo || leafStart2 > hi) {
          const w = witnessBytes[cursor.index];
          if (!w)
            throw new RangeError("range proof witness exhausted");
          cursor.index += 1;
          return w;
        }
        if (height === 0)
          return hash(Uint8Array.of(0), bodyDigests[leafStart2 - lo]);
        const half = 2 ** (height - 1), left = await reconstruct(pos - span, height - 1, leafStart2), right = await reconstruct(pos - 1, height - 1, leafStart2 + half);
        return parent(hash, left, right, pos);
      };
      const reconstructedPeaks = [];
      let leafStart = 0;
      for (const p of peaks) {
        const h = heightAt(p);
        reconstructedPeaks.push(await reconstruct(p, h, leafStart));
        leafStart += 2 ** h;
      }
      if (cursor.index !== witnessBytes.length)
        return false;
      return same(await rootFromPeaks(hash, reconstructedPeaks), root);
    } catch {
      return false;
    }
  }
  var ok = (x) => x.length === 32, same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]), be64 = (n) => {
    const x = new Uint8Array(8);
    new DataView(x.buffer).setBigUint64(0, n);
    return x;
  }, parent = (hash, l, r, p) => hash(be64(BigInt(p + 1)), l, r), toHex = (x) => Array.from(x, (b) => b.toString(16).padStart(2, "0")).join(""), hex = (x) => /^[0-9a-f]{64}$/u.test(x) ? Uint8Array.from(x.match(/../gu), (b) => Number.parseInt(b, 16)) : undefined, MAX_MMR_SIZE, MmrTree = class {
    constructor(hash, nodes = []) {
      this.hash = hash;
      const leaves = leafCount(BigInt(nodes.length));
      if (leaves === undefined || nodes.some((x) => !ok(x)))
        throw new TypeError("invalid complete MMR nodes");
      const s = shape(Number(leaves));
      this.meta.push(...s.meta);
      this.peaks.push(...s.peaks);
      this.leafPositions.push(...s.leaves);
      this.nodes_.push(...nodes.map((node) => Uint8Array.from(node)));
      this.ready = this.validate();
    }
    hash;
    nodes_ = [];
    meta = [];
    peaks = [];
    leafPositions = [];
    ready;
    async validate() {
      for (let position = 0;position < this.meta.length; position += 1) {
        const node = this.meta[position];
        if (node.left === undefined || node.right === undefined)
          continue;
        const expected = await parent(this.hash, this.nodes_[node.left], this.nodes_[node.right], position);
        if (!same(expected, this.nodes_[position]))
          throw new TypeError(`MMR interior node ${position} does not match its children`);
      }
    }
    get size() {
      return BigInt(this.nodes_.length);
    }
    nodes() {
      return this.nodes_.map((node) => Uint8Array.from(node));
    }
    peakHashes() {
      return this.peaks.map((p) => Uint8Array.from(this.nodes_[p]));
    }
    async peakHashesAt(size) {
      await this.ready;
      const leaves = leafCount(size);
      if (leaves === undefined || size > this.size)
        throw new RangeError("invalid historical MMR size");
      return shape(Number(leaves)).peaks.map((position) => Uint8Array.from(this.nodes_[position]));
    }
    siblingPath(start) {
      return path({ meta: this.meta, peaks: this.peaks, leaves: this.leafPositions }, this.nodes_, start);
    }
    async append(value) {
      await this.ready;
      if (!ok(value))
        throw new TypeError("CLL leaf value must be exactly 32 bytes");
      let p = this.nodes_.length;
      this.nodes_.push(await this.hash(Uint8Array.of(0), value));
      this.meta.push({ height: 0 });
      this.leafPositions.push(p);
      while (this.peaks.length && this.meta[this.peaks.at(-1)].height === this.meta[p].height) {
        const l = this.peaks.pop(), q = this.nodes_.length;
        this.nodes_.push(await parent(this.hash, this.nodes_[l], this.nodes_[p], q));
        this.meta.push({ height: this.meta[p].height + 1, left: l, right: p });
        this.meta[l].parent = q;
        this.meta[p].parent = q;
        p = q;
      }
      this.peaks.push(p);
      return this.size;
    }
    async appendHexIdentity(identity) {
      const value = hex(identity);
      if (!value)
        throw new TypeError("identity must be 64 lowercase hexadecimal characters");
      return this.append(value);
    }
    async root() {
      await this.ready;
      return rootFromPeaks(this.hash, this.peakHashes());
    }
    async inclusionProof(leafIndex) {
      await this.ready;
      const leaf = this.leafPositions[Number(leafIndex)];
      if (leaf === undefined)
        throw new RangeError("leaf index out of range");
      const proof = this.siblingPath(leaf);
      let position = leaf;
      while (this.meta[position].parent !== undefined)
        position = this.meta[position].parent;
      const peakIndex = this.peaks.indexOf(position);
      const right = this.peaks.slice(peakIndex + 1).map((item) => this.nodes_[item]);
      if (right.length !== 0)
        proof.push(await rootFromPeaks(this.hash, right));
      for (let index = peakIndex - 1;index >= 0; index -= 1)
        proof.push(Uint8Array.from(this.nodes_[this.peaks[index]]));
      return proof;
    }
    async consistencyProof(oldSize) {
      await this.ready;
      const oldLeaves = leafCount(oldSize);
      if (oldLeaves === undefined || oldSize <= 0n || oldSize > this.size)
        throw new RangeError("invalid previous MMR size");
      const oldShape = shape(Number(oldLeaves));
      return {
        oldSize,
        newSize: this.size,
        oldPeaks: oldShape.peaks.map((position) => Uint8Array.from(this.nodes_[position])),
        witness: oldShape.peaks.map((oldPeak) => this.siblingPath(oldPeak)),
        newPeaks: this.peakHashes()
      };
    }
  };
  var init_chunk_JR35ZH2C = __esm(() => {
    init_cborg();
    MAX_MMR_SIZE = 2n ** 50n;
  });

  // node_modules/@action-state-group/cll/dist/chunk-X2Y6VH3Q.js
  function validateIdentifier(value) {
    const length = new TextEncoder().encode(value).length;
    if (length < 1 || length > limits.identifier || !/^[A-Za-z0-9._:/-]+$/u.test(value))
      throw new CllError("invalid", "identifier must be 1..191 UTF-8 bytes in the portable subset");
  }
  var limits, CllError;
  var init_chunk_X2Y6VH3Q = __esm(() => {
    limits = Object.freeze({
      entryBytes: 32,
      witnesses: 32,
      checkpointPayload: 64 << 10,
      journalEvent: 4 << 20,
      receipt: 2 << 20,
      identifier: 191,
      reason: 4096,
      scanDefault: 100,
      scanMax: 1000
    });
    CllError = class extends Error {
      constructor(code, message, options) {
        super(message, options);
        this.code = code;
        this.name = "CllError";
      }
      code;
    };
  });

  // node_modules/@noble/hashes/_u64.js
  function fromBig(n, le = false) {
    if (le)
      return { h: Number(n & U32_MASK64), l: Number(n >> _32n & U32_MASK64) };
    return { h: Number(n >> _32n & U32_MASK64) | 0, l: Number(n & U32_MASK64) | 0 };
  }
  function split(lst, le = false) {
    const len = lst.length;
    let Ah = new Uint32Array(len);
    let Al = new Uint32Array(len);
    for (let i = 0;i < len; i++) {
      const { h, l } = fromBig(lst[i], le);
      [Ah[i], Al[i]] = [h, l];
    }
    return [Ah, Al];
  }
  function setU64FromNum(view, byteOffset, n, isLE) {
    const h = fromNumH(n);
    const l = fromNumL(n);
    view.setUint32(byteOffset, isLE ? l : h, isLE);
    view.setUint32(byteOffset + 4, isLE ? h : l, isLE);
  }
  function add(Ah, Al, Bh, Bl2) {
    const l = (Al >>> 0) + (Bl2 >>> 0);
    return { h: Ah + Bh + (l / 2 ** 32 | 0) | 0, l: l | 0 };
  }
  var U32_MASK64, _32n, fromNumH = (n) => n / 2 ** 32 | 0, fromNumL = (n) => n >>> 0, shrSH = (h, _l, s) => h >>> s, shrSL = (h, l, s) => h << 32 - s | l >>> s, rotrSH = (h, l, s) => h >>> s | l << 32 - s, rotrSL = (h, l, s) => h << 32 - s | l >>> s, rotrBH = (h, l, s) => h << 64 - s | l >>> s - 32, rotrBL = (h, l, s) => h >>> s - 32 | l << 64 - s, add3L = (Al, Bl2, Cl) => (Al >>> 0) + (Bl2 >>> 0) + (Cl >>> 0), add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0, add4L = (Al, Bl2, Cl, Dl) => (Al >>> 0) + (Bl2 >>> 0) + (Cl >>> 0) + (Dl >>> 0), add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0, add5L = (Al, Bl2, Cl, Dl, El) => (Al >>> 0) + (Bl2 >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0), add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;
  var init__u64 = __esm(() => {
    U32_MASK64 = /* @__PURE__ */ (() => BigInt(2 ** 32 - 1))();
    _32n = /* @__PURE__ */ BigInt(32);
  });

  // node_modules/@noble/hashes/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  function anumber(n, title = "") {
    if (typeof n !== "number")
      throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0)
      throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function abytes(value, length, title = "") {
    if (isBytes(value) && (length === undefined || value.length === length))
      return value;
    if (length !== undefined)
      anumber(length, "length");
    const bytes = isBytes(value);
    const ofLen = length !== undefined ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes)
      throw new TypeError(message);
    throw new RangeError(message);
  }
  function aexists(instance, checkFinished = true) {
    if (instance.destroyed)
      throw new Error("hash was destroyed");
    if (checkFinished && instance.finished)
      throw new Error("digest() was already called");
  }
  function aoutput(out, instance) {
    abytes(out, undefined, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function clean(...arrays) {
    for (let i = 0;i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  function bytesToHex(bytes) {
    abytes(bytes);
    if (hasHexBuiltin)
      return bytes.toHex();
    let hex2 = "";
    for (let i = 0;i < bytes.length; i++) {
      hex2 += hexes[bytes[i]];
    }
    return hex2;
  }
  function asciiToBase16(ch) {
    return ch >= 48 && ch <= 57 ? ch - 48 : ch >= 65 && ch <= 70 ? ch - (65 - 10) : ch >= 97 && ch <= 102 ? ch - (97 - 10) : undefined;
  }
  function hexToBytes2(hex2) {
    if (typeof hex2 !== "string")
      throw new TypeError("hex string expected, got " + typeof hex2);
    if (hasHexBuiltin) {
      try {
        return Uint8Array.fromHex(hex2);
      } catch (error) {
        if (error instanceof SyntaxError)
          throw new RangeError(error.message);
        throw error;
      }
    }
    const hl = hex2.length;
    const al = hl / 2;
    if (hl % 2)
      throw new RangeError("hex string expected, got unpadded hex of length " + hl);
    const array2 = new Uint8Array(al);
    for (let ai = 0, hi = 0;ai < al; ai++, hi += 2) {
      const n1 = asciiToBase16(hex2.charCodeAt(hi));
      const n2 = asciiToBase16(hex2.charCodeAt(hi + 1));
      if (n1 === undefined || n2 === undefined) {
        const char = hex2[hi] + hex2[hi + 1];
        throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array2[ai] = n1 * 16 + n2;
    }
    return array2;
  }
  function concatBytes(...arrays) {
    let sum = 0;
    for (let i = 0;i < arrays.length; i++) {
      const a = arrays[i];
      abytes(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0;i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts") {
    aopts(defaults, "defaults");
    if (opts !== undefined)
      aopts(opts, title);
    const merged = Object.assign(Object.create(null), defaults, opts);
    return merged;
  }
  function createHasher(hashCons, info = {}) {
    if (typeof hashCons !== "function")
      throw new TypeError('"hashCons" expected function, got type=' + typeof hashCons);
    info = checkOpts({}, info, "info");
    const hashC = (msg, opts) => hashCons(opts).update(msg).digest();
    const tmp = hashCons(undefined);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = (opts) => hashCons(opts);
    Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function randomBytes(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr?.getRandomValues !== "function")
      throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536)
      throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr.getRandomValues(new Uint8Array(bytesLength));
  }
  var atitle = (title) => title ? `"${title}" ` : "", aobject = (value, label) => {
    if (value === null || typeof value !== "object" || Array.isArray(value))
      throw new TypeError((label === "object" ? "" : `"${label}" `) + "expected object, got type=" + typeof value);
  }, aopts = (value, label) => {
    aobject(value, label);
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null)
      throw new TypeError(`"${label}" expected plain object`);
    if (Object.hasOwn(value, "__proto__"))
      throw new TypeError(`"${label}.__proto__" is not allowed`);
  }, hasHexBuiltin, hexes, oidNist = (suffix) => ({
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });
  var init_utils = __esm(() => {
    hasHexBuiltin = /* @__PURE__ */ (() => typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function")();
    hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
  });

  // node_modules/@noble/hashes/_md.js
  class HashMD {
    blockLen;
    outputLen;
    canXOF = false;
    padOffset;
    isLE;
    buffer;
    view;
    finished = false;
    length = 0;
    pos = 0;
    destroyed = false;
    constructor(blockLen, outputLen, padOffset, isLE) {
      this.blockLen = blockLen;
      this.outputLen = outputLen;
      this.padOffset = padOffset;
      this.isLE = isLE;
      this.buffer = new Uint8Array(blockLen);
      this.view = createView(this.buffer);
    }
    update(data) {
      aexists(this);
      abytes(data);
      const { view, buffer: buffer2, blockLen } = this;
      const len = data.length;
      let processed = false;
      for (let pos = 0;pos < len; ) {
        const take = Math.min(blockLen - this.pos, len - pos);
        if (take === blockLen) {
          const dataView2 = createView(data);
          for (;blockLen <= len - pos; pos += blockLen)
            this.process(dataView2, pos);
          processed = true;
          continue;
        }
        buffer2.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
        this.pos += take;
        pos += take;
        if (this.pos === blockLen) {
          this.process(view, 0);
          this.pos = 0;
          processed = true;
        }
      }
      this.length += data.length;
      if (processed)
        this.roundClean();
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const { buffer: buffer2, view, blockLen, isLE } = this;
      let { pos } = this;
      buffer2[pos++] = 128;
      buffer2.fill(0, pos);
      if (this.padOffset > blockLen - pos) {
        this.process(view, 0);
        buffer2.fill(0);
      }
      setU64FromNum(view, blockLen - 8, this.length * 8, isLE);
      this.process(view, 0);
      this.roundClean();
      const oview = out === buffer2 ? view : createView(out);
      const len = this.outputLen;
      const outLen = len / 4;
      const state = this.get();
      if (len % 4 || outLen > state.length)
        throw new Error("invalid outputLen");
      for (let i = 0;i < outLen; i++)
        oview.setUint32(4 * i, state[i], isLE);
    }
    digest() {
      const { buffer: buffer2, outputLen } = this;
      this.digestInto(buffer2);
      const res = buffer2.slice(0, outputLen);
      this.destroy();
      return res;
    }
    _cloneIntoMeta(to) {
      const { buffer: buffer2, length, finished, destroyed, pos } = this;
      to.destroyed = destroyed;
      to.finished = finished;
      to.length = length;
      to.pos = pos;
      if (pos)
        to.buffer.set(buffer2);
      return to;
    }
    clone() {
      return this._cloneInto();
    }
  }
  var SHA512_IV;
  var init__md = __esm(() => {
    init__u64();
    init_utils();
    SHA512_IV = /* @__PURE__ */ Uint32Array.from([
      1779033703,
      4089235720,
      3144134277,
      2227873595,
      1013904242,
      4271175723,
      2773480762,
      1595750129,
      1359893119,
      2917565137,
      2600822924,
      725511199,
      528734635,
      4215389547,
      1541459225,
      327033209
    ]);
  });

  // node_modules/@noble/hashes/sha2.js
  var K512, SHA512_Kh, SHA512_Kl, SHA512_W_H, SHA512_W_L, SHA2_64B, _SHA512, sha512;
  var init_sha2 = __esm(() => {
    init__md();
    init__u64();
    init_utils();
    K512 = /* @__PURE__ */ (() => split([
      "0x428a2f98d728ae22",
      "0x7137449123ef65cd",
      "0xb5c0fbcfec4d3b2f",
      "0xe9b5dba58189dbbc",
      "0x3956c25bf348b538",
      "0x59f111f1b605d019",
      "0x923f82a4af194f9b",
      "0xab1c5ed5da6d8118",
      "0xd807aa98a3030242",
      "0x12835b0145706fbe",
      "0x243185be4ee4b28c",
      "0x550c7dc3d5ffb4e2",
      "0x72be5d74f27b896f",
      "0x80deb1fe3b1696b1",
      "0x9bdc06a725c71235",
      "0xc19bf174cf692694",
      "0xe49b69c19ef14ad2",
      "0xefbe4786384f25e3",
      "0x0fc19dc68b8cd5b5",
      "0x240ca1cc77ac9c65",
      "0x2de92c6f592b0275",
      "0x4a7484aa6ea6e483",
      "0x5cb0a9dcbd41fbd4",
      "0x76f988da831153b5",
      "0x983e5152ee66dfab",
      "0xa831c66d2db43210",
      "0xb00327c898fb213f",
      "0xbf597fc7beef0ee4",
      "0xc6e00bf33da88fc2",
      "0xd5a79147930aa725",
      "0x06ca6351e003826f",
      "0x142929670a0e6e70",
      "0x27b70a8546d22ffc",
      "0x2e1b21385c26c926",
      "0x4d2c6dfc5ac42aed",
      "0x53380d139d95b3df",
      "0x650a73548baf63de",
      "0x766a0abb3c77b2a8",
      "0x81c2c92e47edaee6",
      "0x92722c851482353b",
      "0xa2bfe8a14cf10364",
      "0xa81a664bbc423001",
      "0xc24b8b70d0f89791",
      "0xc76c51a30654be30",
      "0xd192e819d6ef5218",
      "0xd69906245565a910",
      "0xf40e35855771202a",
      "0x106aa07032bbd1b8",
      "0x19a4c116b8d2d0c8",
      "0x1e376c085141ab53",
      "0x2748774cdf8eeb99",
      "0x34b0bcb5e19b48a8",
      "0x391c0cb3c5c95a63",
      "0x4ed8aa4ae3418acb",
      "0x5b9cca4f7763e373",
      "0x682e6ff3d6b2b8a3",
      "0x748f82ee5defb2fc",
      "0x78a5636f43172f60",
      "0x84c87814a1f0ab72",
      "0x8cc702081a6439ec",
      "0x90befffa23631e28",
      "0xa4506cebde82bde9",
      "0xbef9a3f7b2c67915",
      "0xc67178f2e372532b",
      "0xca273eceea26619c",
      "0xd186b8c721c0c207",
      "0xeada7dd6cde0eb1e",
      "0xf57d4f7fee6ed178",
      "0x06f067aa72176fba",
      "0x0a637dc5a2c898a6",
      "0x113f9804bef90dae",
      "0x1b710b35131c471b",
      "0x28db77f523047d84",
      "0x32caab7b40c72493",
      "0x3c9ebe0a15c9bebc",
      "0x431d67c49c100d4c",
      "0x4cc5d4becb3e42b6",
      "0x597f299cfc657e2a",
      "0x5fcb6fab3ad6faec",
      "0x6c44198c4a475817"
    ].map((n) => BigInt(n))))();
    SHA512_Kh = /* @__PURE__ */ (() => K512[0])();
    SHA512_Kl = /* @__PURE__ */ (() => K512[1])();
    SHA512_W_H = /* @__PURE__ */ new Uint32Array(80);
    SHA512_W_L = /* @__PURE__ */ new Uint32Array(80);
    SHA2_64B = class SHA2_64B extends HashMD {
      Ah = 0;
      Al = 0;
      Bh = 0;
      Bl = 0;
      Ch = 0;
      Cl = 0;
      Dh = 0;
      Dl = 0;
      Eh = 0;
      El = 0;
      Fh = 0;
      Fl = 0;
      Gh = 0;
      Gl = 0;
      Hh = 0;
      Hl = 0;
      constructor(outputLen, IV) {
        super(128, outputLen, 16, false);
        this.Ah = IV[0] | 0;
        this.Al = IV[1] | 0;
        this.Bh = IV[2] | 0;
        this.Bl = IV[3] | 0;
        this.Ch = IV[4] | 0;
        this.Cl = IV[5] | 0;
        this.Dh = IV[6] | 0;
        this.Dl = IV[7] | 0;
        this.Eh = IV[8] | 0;
        this.El = IV[9] | 0;
        this.Fh = IV[10] | 0;
        this.Fl = IV[11] | 0;
        this.Gh = IV[12] | 0;
        this.Gl = IV[13] | 0;
        this.Hh = IV[14] | 0;
        this.Hl = IV[15] | 0;
      }
      get() {
        const { Ah, Al, Bh, Bl: Bl2, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        return [Ah, Al, Bh, Bl2, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
      }
      set(Ah, Al, Bh, Bl2, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
        this.Ah = Ah | 0;
        this.Al = Al | 0;
        this.Bh = Bh | 0;
        this.Bl = Bl2 | 0;
        this.Ch = Ch | 0;
        this.Cl = Cl | 0;
        this.Dh = Dh | 0;
        this.Dl = Dl | 0;
        this.Eh = Eh | 0;
        this.El = El | 0;
        this.Fh = Fh | 0;
        this.Fl = Fl | 0;
        this.Gh = Gh | 0;
        this.Gl = Gl | 0;
        this.Hh = Hh | 0;
        this.Hl = Hl | 0;
      }
      _cloneInto(to) {
        (to ||= new this.constructor).set(...this.get());
        return this._cloneIntoMeta(to);
      }
      process(view, offset) {
        for (let i = 0;i < 16; i++, offset += 4) {
          SHA512_W_H[i] = view.getUint32(offset);
          SHA512_W_L[i] = view.getUint32(offset += 4);
        }
        for (let i = 16;i < 80; i++) {
          const W15h = SHA512_W_H[i - 15] | 0;
          const W15l = SHA512_W_L[i - 15] | 0;
          const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
          const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
          const W2h = SHA512_W_H[i - 2] | 0;
          const W2l = SHA512_W_L[i - 2] | 0;
          const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
          const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
          const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
          const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
          SHA512_W_H[i] = SUMh | 0;
          SHA512_W_L[i] = SUMl | 0;
        }
        let { Ah, Al, Bh, Bl: Bl2, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl } = this;
        for (let i = 0;i < 80; i++) {
          const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
          const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
          const CHIh = Eh & Fh ^ ~Eh & Gh;
          const CHIl = El & Fl ^ ~El & Gl;
          const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
          const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
          const T1l = T1ll | 0;
          const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
          const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
          const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
          const MAJl = Al & Bl2 ^ Al & Cl ^ Bl2 & Cl;
          Hh = Gh | 0;
          Hl = Gl | 0;
          Gh = Fh | 0;
          Gl = Fl | 0;
          Fh = Eh | 0;
          Fl = El | 0;
          ({ h: Eh, l: El } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
          Dh = Ch | 0;
          Dl = Cl | 0;
          Ch = Bh | 0;
          Cl = Bl2 | 0;
          Bh = Ah | 0;
          Bl2 = Al | 0;
          const All = add3L(T1l, sigma0l, MAJl);
          Ah = add3H(All, T1h, sigma0h, MAJh);
          Al = All | 0;
        }
        ({ h: Ah, l: Al } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
        ({ h: Bh, l: Bl2 } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl2 | 0));
        ({ h: Ch, l: Cl } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
        ({ h: Dh, l: Dl } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
        ({ h: Eh, l: El } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
        ({ h: Fh, l: Fl } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
        ({ h: Gh, l: Gl } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
        ({ h: Hh, l: Hl } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
        this.set(Ah, Al, Bh, Bl2, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
      }
      roundClean() {
        clean(SHA512_W_H, SHA512_W_L);
      }
      destroy() {
        this.destroyed = true;
        clean(this.buffer);
        this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
      }
    };
    _SHA512 = class _SHA512 extends SHA2_64B {
      constructor() {
        super(64, SHA512_IV);
      }
    };
    sha512 = /* @__PURE__ */ createHasher(() => new _SHA512, /* @__PURE__ */ oidNist(3));
  });

  // node_modules/@noble/curves/utils.js
  function aarray(item, title, inner = () => {}) {
    if (!Array.isArray(item))
      throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
    for (let i = 0;i < item.length; i++)
      inner(item[i], `${title}[${i}]`);
    return item;
  }
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value))
      throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function afunction(value, title) {
    if (typeof value !== "function")
      throw new TypeError(`"${title}" is invalid: expected function, got ${typeof value}`);
    return value;
  }
  function abool(value, title = "") {
    if (typeof value !== "boolean")
      throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abignumber(n) {
    if (typeof n === "bigint") {
      if (!isPosBig(n))
        throw new RangeError("positive bigint expected, got " + n);
    } else
      anumber2(n);
    return n;
  }
  function asafenumber(value, title = "") {
    if (typeof value !== "number") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected number, got type=" + typeof value);
    }
    if (!Number.isSafeInteger(value)) {
      const prefix = title && `"${title}" `;
      throw new RangeError(prefix + "expected safe integer, got " + value);
    }
  }
  function hexToNumber(hex2) {
    if (typeof hex2 !== "string")
      throw new TypeError("hex string expected, got " + typeof hex2);
    return hex2 === "" ? _0n : BigInt("0x" + hex2);
  }
  function bytesToNumberBE(bytes) {
    return hexToNumber(bytesToHex(bytes));
  }
  function bytesToNumberLE(bytes) {
    return hexToNumber(bytesToHex(copyBytes(abytes(bytes)).reverse()));
  }
  function numberToBytesBE(n, len) {
    anumber(len);
    if (len === 0)
      throw new Error("zero output length is invalid");
    n = abignumber(n);
    const expectedLen = len * 2;
    const hex2 = n.toString(16);
    if (hex2.length > expectedLen)
      throw new RangeError("number is too large");
    return hexToBytes2(hex2.padStart(expectedLen, "0"));
  }
  function numberToBytesLE(n, len) {
    return numberToBytesBE(n, len).reverse();
  }
  function copyBytes(bytes) {
    return Uint8Array.from(abytes2(bytes));
  }
  function isPosBig(n) {
    return typeof n === "bigint" && _0n <= n;
  }
  function inRange(n, min, max) {
    return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
  }
  function aInRange(title, n, min, max) {
    if (!inRange(n, min, max))
      throw new RangeError("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
  }
  function bitLen(n) {
    if (n < _0n)
      throw new Error("expected non-negative bigint, got " + n);
    return n === _0n ? 0 : n.toString(2).length;
  }
  function validateObject(object2, fields = {}, optFields = {}, title = "object") {
    aobject2(object2, title);
    aobject2(fields, "fields");
    aobject2(optFields, "optFields");
    function checkField(fieldName, expectedType, isOpt) {
      const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
      const val = object2[fieldName];
      if (!Object.hasOwn(object2, fieldName) && (isOpt ? val !== undefined : expectedType !== "function")) {
        throw new TypeError(`${label} is invalid: expected own property`);
      }
      if (isOpt && val === undefined)
        return;
      const current = typeof val;
      if (current !== expectedType || val === null)
        throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
  }
  var abytes2 = (value, length, title) => abytes(value, length, title), anumber2, bytesToHex2, concatBytes2 = (...arrays) => concatBytes(...arrays), hexToBytes3 = (hex2) => hexToBytes2(hex2), isBytes2, randomBytes2 = (bytesLength) => randomBytes(bytesLength), _0n, _1n, atitle2 = (title) => title ? `"${title}" ` : "", bitMask = (n) => {
    asafenumber(n, "n");
    return (_1n << BigInt(n)) - _1n;
  };
  var init_utils2 = __esm(() => {
    init_utils();
    /*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
    anumber2 = anumber;
    bytesToHex2 = bytesToHex;
    isBytes2 = isBytes;
    _0n = /* @__PURE__ */ BigInt(0);
    _1n = /* @__PURE__ */ BigInt(1);
  });

  // node_modules/@noble/curves/abstract/modular.js
  function mod(a, b) {
    if (b <= _0n2)
      throw new Error("mod: expected positive modulus, got " + b);
    const result = a % b;
    return result >= _0n2 ? result : b + result;
  }
  function pow(num, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow: expected modulus > 1, got " + modulo);
    if (typeof power !== "bigint")
      throw new TypeError("invalid exponent: expected bigint, got " + typeof power);
    if (power < _0n2)
      throw new Error("invalid exponent, negatives unsupported");
    if (power === _0n2)
      return _1n2;
    if (power === _1n2)
      return num;
    let d = num % modulo;
    if (d < _0n2)
      d += modulo;
    if (power < POW_WINDOWED_MIN) {
      let p2 = _1n2;
      while (power > _0n2) {
        if (power & _1n2)
          p2 = p2 * d % modulo;
        d = d * d % modulo;
        power >>= _1n2;
      }
      return p2;
    }
    const digits = [];
    while (power > _0n2) {
      digits.push(Number(power & _15n));
      power >>= _4n;
    }
    const table = new Array(16);
    table[0] = _1n2;
    table[1] = d;
    for (let i = 2;i < 16; i++)
      table[i] = table[i - 1] * d % modulo;
    let p = table[digits[digits.length - 1]];
    for (let w = digits.length - 2;w >= 0; w--) {
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      p = p * p % modulo;
      const digit = digits[w];
      if (digit !== 0)
        p = p * table[digit] % modulo;
    }
    return p;
  }
  function pow2(x, power, modulo) {
    if (modulo <= _1n2)
      throw new Error("pow2: expected modulus > 1, got " + modulo);
    if (power < _0n2)
      throw new Error("pow2: expected non-negative exponent, got " + power);
    let res = x;
    while (power-- > _0n2) {
      res *= res;
      res %= modulo;
    }
    return res;
  }
  function invert(number, modulo) {
    if (number === _0n2)
      throw new Error("invert: expected non-zero number");
    if (modulo <= _1n2)
      throw new Error("invert: expected modulus > 1, got " + modulo);
    let a = mod(number, modulo);
    let b = modulo;
    let x = _0n2, u = _1n2;
    while (a !== _0n2) {
      const q = b / a;
      const r = b - a * q;
      const m = x - u * q;
      b = a, a = r, x = u, u = m;
    }
    const gcd = b;
    if (gcd !== _1n2)
      throw new Error("invert: does not exist");
    return mod(x, modulo);
  }
  function assertIsSquare(Fp, root, n) {
    const F = Fp;
    if (!F.eql(F.sqr(root), n))
      throw new Error("Cannot find square root");
  }
  function aoddModulus(order, fnName) {
    if ((order & _1n2) === _0n2)
      throw new Error(fnName + ": expected odd modulus, got " + order);
  }
  function sqrt3mod4(Fp, n) {
    const F = Fp;
    const p1div4 = (F.ORDER + _1n2) / _4n;
    const root = F.pow(n, p1div4);
    assertIsSquare(F, root, n);
    return root;
  }
  function sqrt5mod8(Fp, n) {
    const F = Fp;
    const p5div8 = (F.ORDER - _5n) / _8n;
    const n2 = F.mul(n, _2n);
    const v = F.pow(n2, p5div8);
    const nv = F.mul(n, v);
    const i = F.mul(F.mul(nv, _2n), v);
    const root = F.mul(nv, F.sub(i, F.ONE));
    assertIsSquare(F, root, n);
    return root;
  }
  function sqrt9mod16(P) {
    const Fp_ = Field(P);
    const tn = tonelliShanks(P);
    const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
    const c2 = tn(Fp_, c1);
    const c3 = tn(Fp_, Fp_.neg(c1));
    const c4 = (P + _7n) / _16n;
    return (Fp, n) => {
      const F = Fp;
      let tv1 = F.pow(n, c4);
      let tv2 = F.mul(tv1, c1);
      const tv3 = F.mul(tv1, c2);
      const tv4 = F.mul(tv1, c3);
      const e1 = F.eql(F.sqr(tv2), n);
      const e2 = F.eql(F.sqr(tv3), n);
      tv1 = F.cmov(tv1, tv2, e1);
      tv2 = F.cmov(tv4, tv3, e2);
      const e3 = F.eql(F.sqr(tv2), n);
      const root = F.cmov(tv1, tv2, e3);
      assertIsSquare(F, root, n);
      return root;
    };
  }
  function tonelliShanks(P) {
    if (P < _3n)
      throw new Error("sqrt is not defined for small field");
    aoddModulus(P, "tonelliShanks");
    let Q = P - _1n2;
    let S = 0;
    while (Q % _2n === _0n2) {
      Q /= _2n;
      S++;
    }
    let Z = _2n;
    const _Fp = Field(P);
    while (FpLegendre(_Fp, Z) === 1) {
      if (Z++ > 1000)
        throw new Error("Cannot find square root: probably non-prime P");
    }
    if (S === 1)
      return sqrt3mod4;
    let cc = _Fp.pow(Z, Q);
    const Q1div2 = (Q + _1n2) / _2n;
    return function tonelliSlow(Fp, n) {
      const F = Fp;
      if (F.is0(n))
        return n;
      if (FpLegendre(F, n) !== 1)
        throw new Error("Cannot find square root");
      let M = S;
      let c = F.mul(F.ONE, cc);
      let t = F.pow(n, Q);
      let R = F.pow(n, Q1div2);
      while (!F.eql(t, F.ONE)) {
        if (F.is0(t))
          throw new Error("Cannot find square root: probably non-prime P");
        let i = 1;
        let t_tmp = F.sqr(t);
        while (!F.eql(t_tmp, F.ONE)) {
          i++;
          t_tmp = F.sqr(t_tmp);
          if (i === M)
            throw new Error("Cannot find square root");
        }
        const exponent = _1n2 << BigInt(M - i - 1);
        const b = F.pow(c, exponent);
        M = i;
        c = F.sqr(b);
        t = F.mul(t, c);
        R = F.mul(R, b);
      }
      return R;
    };
  }
  function FpSqrt(P) {
    aoddModulus(P, "Fp.sqrt");
    if (P % _4n === _3n)
      return sqrt3mod4;
    if (P % _8n === _5n)
      return sqrt5mod8;
    if (P % _16n === _9n)
      return sqrt9mod16(P);
    return tonelliShanks(P);
  }
  function validateField(field) {
    aobject2(field, "field");
    if (typeof field.ORDER !== "bigint")
      throw new TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof field.ORDER);
    asafenumber(field.BYTES, "BYTES");
    asafenumber(field.BITS, "BITS");
    for (const name of FIELD_FIELDS)
      afunction(field[name], "field." + name);
    if (field.BYTES < 1 || field.BITS < 1)
      throw new Error("invalid field: expected BYTES/BITS > 0");
    if (field.ORDER <= _1n2)
      throw new Error("invalid field: expected ORDER > 1, got " + field.ORDER);
    return field;
  }
  function FpInvertBatch(Fp, nums, passZero = false) {
    validateField(Fp);
    aarray(nums, "nums");
    abool(passZero, "passZero");
    const F = Fp;
    const inverted = new Array(nums.length).fill(passZero ? F.ZERO : undefined);
    const multipliedAcc = nums.reduce((acc, num, i) => {
      if (F.is0(num))
        return acc;
      inverted[i] = acc;
      return F.mul(acc, num);
    }, F.ONE);
    const invertedAcc = F.inv(multipliedAcc);
    nums.reduceRight((acc, num, i) => {
      if (F.is0(num))
        return acc;
      inverted[i] = F.mul(acc, inverted[i]);
      return F.mul(acc, num);
    }, invertedAcc);
    return inverted;
  }
  function FpLegendre(Fp, n) {
    validateField(Fp);
    const F = Fp;
    aoddModulus(F.ORDER, "FpLegendre");
    const p1mod2 = (F.ORDER - _1n2) / _2n;
    const powered = F.pow(n, p1mod2);
    const yes = F.eql(powered, F.ONE);
    const zero = F.eql(powered, F.ZERO);
    const no = F.eql(powered, F.neg(F.ONE));
    if (!yes && !zero && !no)
      throw new Error("invalid Legendre symbol result");
    return yes ? 1 : zero ? 0 : -1;
  }
  function nLength(n, nBitLength) {
    if (nBitLength !== undefined)
      anumber2(nBitLength);
    if (n <= _0n2)
      throw new Error("invalid n length: expected positive n, got " + n);
    if (nBitLength !== undefined && nBitLength < 1)
      throw new Error("invalid n length: expected positive bit length, got " + nBitLength);
    const bits = bitLen(n);
    if (nBitLength !== undefined && nBitLength < bits)
      throw new Error(`invalid n length: expected nBitLength (${nBitLength}) >= bitLen(n) (${bits})`);
    const _nBitLength = nBitLength !== undefined ? nBitLength : bits;
    const nByteLength = Math.ceil(_nBitLength / 8);
    return { nBitLength: _nBitLength, nByteLength };
  }

  class _Field {
    ORDER;
    BITS;
    BYTES;
    isLE;
    ZERO = _0n2;
    ONE = _1n2;
    _lengths;
    _mod;
    constructor(ORDER, opts = {}) {
      if (ORDER <= _1n2)
        throw new Error("invalid field: expected ORDER > 1, got " + ORDER);
      let _nbitLength = undefined;
      this.isLE = false;
      if (opts != null && typeof opts === "object") {
        if (typeof opts.BITS === "number")
          _nbitLength = opts.BITS;
        if (typeof opts.sqrt === "function")
          Object.defineProperty(this, "sqrt", { value: opts.sqrt, enumerable: true });
        if (typeof opts.isLE === "boolean")
          this.isLE = opts.isLE;
        if (opts.allowedLengths)
          this._lengths = Object.freeze(opts.allowedLengths.slice());
        if (typeof opts.modFromBytes === "boolean")
          this._mod = opts.modFromBytes;
      }
      const { nBitLength, nByteLength } = nLength(ORDER, _nbitLength);
      if (nByteLength > 2048)
        throw new Error("invalid field: expected ORDER of <= 2048 bytes");
      this.ORDER = ORDER;
      this.BITS = nBitLength;
      this.BYTES = nByteLength;
      Object.freeze(this);
    }
    create(num) {
      return mod(num, this.ORDER);
    }
    isValid(num) {
      if (typeof num !== "bigint")
        throw new TypeError("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < this.ORDER;
    }
    is0(num) {
      return num === _0n2;
    }
    isValidNot0(num) {
      return !this.is0(num) && this.isValid(num);
    }
    isOdd(num) {
      return (num & _1n2) === _1n2;
    }
    neg(num) {
      return mod(-num, this.ORDER);
    }
    eql(lhs, rhs) {
      return lhs === rhs;
    }
    sqr(num) {
      return mod(num * num, this.ORDER);
    }
    add(lhs, rhs) {
      return mod(lhs + rhs, this.ORDER);
    }
    sub(lhs, rhs) {
      return mod(lhs - rhs, this.ORDER);
    }
    mul(lhs, rhs) {
      return mod(lhs * rhs, this.ORDER);
    }
    pow(num, power) {
      return pow(num, power, this.ORDER);
    }
    div(lhs, rhs) {
      return mod(lhs * invert(rhs, this.ORDER), this.ORDER);
    }
    sqrN(num) {
      return num * num;
    }
    addN(lhs, rhs) {
      return lhs + rhs;
    }
    subN(lhs, rhs) {
      return lhs - rhs;
    }
    mulN(lhs, rhs) {
      return lhs * rhs;
    }
    inv(num) {
      return invert(num, this.ORDER);
    }
    sqrt(num) {
      let sqrt = FIELD_SQRT.get(this);
      if (!sqrt)
        FIELD_SQRT.set(this, sqrt = FpSqrt(this.ORDER));
      return sqrt(this, num);
    }
    toBytes(num) {
      return this.isLE ? numberToBytesLE(num, this.BYTES) : numberToBytesBE(num, this.BYTES);
    }
    fromBytes(bytes, skipValidation = false) {
      abytes2(bytes);
      const { _lengths: allowedLengths, BYTES, isLE, ORDER, _mod: modFromBytes } = this;
      if (allowedLengths) {
        if (bytes.length < 1 || !allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES)
        throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes)
        scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!this.isValid(scalar))
          throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    }
    invertBatch(lst) {
      return FpInvertBatch(this, lst, true);
    }
    cmov(a, b, condition) {
      abool(condition, "condition");
      return condition ? b : a;
    }
  }
  function Field(ORDER, opts = {}) {
    Object.freeze(_Field.prototype);
    return new _Field(ORDER, opts);
  }
  var _0n2, _1n2, _2n, _3n, _4n, _5n, _7n, _8n, _9n, _15n, _16n, POW_WINDOWED_MIN, isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2, FIELD_FIELDS, FIELD_SQRT;
  var init_modular = __esm(() => {
    init_utils2();
    /*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
    _0n2 = /* @__PURE__ */ BigInt(0);
    _1n2 = /* @__PURE__ */ BigInt(1);
    _2n = /* @__PURE__ */ BigInt(2);
    _3n = /* @__PURE__ */ BigInt(3);
    _4n = /* @__PURE__ */ BigInt(4);
    _5n = /* @__PURE__ */ BigInt(5);
    _7n = /* @__PURE__ */ BigInt(7);
    _8n = /* @__PURE__ */ BigInt(8);
    _9n = /* @__PURE__ */ BigInt(9);
    _15n = /* @__PURE__ */ BigInt(15);
    _16n = /* @__PURE__ */ BigInt(16);
    POW_WINDOWED_MIN = /* @__PURE__ */ BigInt("0x10000000000000000");
    FIELD_FIELDS = [
      "create",
      "isValid",
      "is0",
      "neg",
      "inv",
      "sqrt",
      "sqr",
      "eql",
      "add",
      "sub",
      "mul",
      "pow",
      "div",
      "addN",
      "subN",
      "mulN",
      "sqrN"
    ];
    FIELD_SQRT = new WeakMap;
  });

  // node_modules/@noble/curves/abstract/curve.js
  function validatePointCons(Point) {
    const pc = Point;
    if (typeof pc !== "function")
      throw new TypeError('"Point" expected constructor, got type=' + typeof Point);
    afunction(pc.fromAffine, "Point.fromAffine");
    afunction(pc.fromBytes, "Point.fromBytes");
    afunction(pc.fromHex, "Point.fromHex");
    aobject2(pc.BASE, "Point.BASE");
    aobject2(pc.ZERO, "Point.ZERO");
    validateField(pc.Fp);
    validateField(pc.Fn);
  }
  function normalizeZ(c, points) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
    return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
  }
  function validateW(W, bits, min = 1) {
    if (!Number.isSafeInteger(W) || W < min || W > bits)
      throw new Error("invalid window size, expected [" + min + ".." + bits + "], got W=" + W);
  }
  function validateTableBytes(numPoints, fpBytes) {
    const bytes = numPoints * (4 * fpBytes + 128);
    if (bytes > TABLE_BYTES_MAX)
      throw new Error("invalid window size: table would need ~" + Math.ceil(bytes / 2 ** 20) + " MiB, max " + TABLE_BYTES_MAX / 2 ** 20 + " MiB");
  }
  function probeRandomBytes(randomBytes3, length) {
    if (randomBytes3 === undefined)
      return;
    afunction(randomBytes3, "randomBytes");
    try {
      const probe = randomBytes3(length);
      if (!isBytes2(probe) || probe.length !== length)
        return;
    } catch {
      return;
    }
    return randomBytes3;
  }
  function validateMSMPoints(points, c) {
    aarray(points, "points");
    points.forEach((p, i) => {
      if (!(p instanceof c))
        throw new Error("invalid point at index " + i);
    });
  }
  function validateMSMScalars(scalars, field, maxScalar) {
    if (!Array.isArray(scalars))
      throw new Error("array of scalars expected");
    scalars.forEach((s, i) => {
      const ok2 = maxScalar === undefined ? field.isValid(s) : isPosBig(s) && s < maxScalar;
      if (!ok2)
        throw new Error("invalid scalar at index " + i);
    });
  }
  function getWindowSize(P) {
    return pointWindowSizes.get(P) || 1;
  }
  function oddMultiples(p, size) {
    const dbl = p.double();
    const t = [p];
    for (let j = 1;j < size; j++)
      t.push(t[j - 1].add(dbl));
    return t;
  }
  function wnafDigits(n, W) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const d = [];
    while (n > _0n3) {
      let w = 0;
      if (n & _1n3) {
        w = Number(n & mask);
        if (w >= half)
          w -= size;
        n -= BigInt(w);
      }
      d.push(w);
      n >>= _1n3;
    }
    return d;
  }
  function signedWindowDigits(n, W, windows) {
    const size = 2 ** W;
    const half = size / 2;
    const mask = BigInt(size - 1);
    const shiftBy = BigInt(W);
    const d = [];
    for (let w = 0;w < windows; w++) {
      let v = Number(n & mask);
      n >>= shiftBy;
      if (v > half) {
        v -= size;
        n += _1n3;
      }
      d.push(v);
    }
    if (n !== _0n3)
      throw new Error("invalid wnaf");
    return d;
  }
  function wnafWalk(zero, tables, digits) {
    let max = 0;
    for (const d of digits)
      max = Math.max(max, d.length);
    let acc = zero;
    for (let bit = max - 1;bit >= 0; bit--) {
      if (bit !== max - 1)
        acc = acc.double();
      for (let i = 0;i < digits.length; i++) {
        const w = digits[i][bit];
        if (w) {
          const item = tables[i][Math.abs(w) - 1 >> 1];
          acc = acc.add(w < 0 ? item.negate() : item);
        }
      }
    }
    return acc;
  }

  class ScalarMultiplier {
    Point;
    BASE;
    ZERO;
    randomBytes;
    wnafPrecomputes = new WeakMap;
    baseCanBeBlinded;
    bits;
    constructor(Point, randomBytes3) {
      validatePointCons(Point);
      this.randomBytes = probeRandomBytes(randomBytes3, BLIND_BYTES);
      this.Point = Point;
      this.BASE = Point.BASE;
      this.ZERO = Point.ZERO;
      this.bits = Point.Fn.BITS;
    }
    buildWnafTable(point, W, bits) {
      const windows = Math.ceil(bits / W) + 1;
      const half = 2 ** (W - 1);
      const comp = [];
      let base = point;
      for (let w = 0;w < windows; w++) {
        let acc = base;
        for (let i = 0;i < half; i++) {
          comp.push(acc);
          acc = acc.add(base);
        }
        base = comp[comp.length - 1].double();
      }
      return { W, bits, windows, comp };
    }
    wnafCachedCT(precomputes, n) {
      const { W, windows, comp } = precomputes;
      const half = 2 ** (W - 1);
      const digits = signedWindowDigits(n, W, windows);
      let p = this.ZERO;
      let f = this.BASE;
      for (let w = 0;w < windows; w++) {
        const digit = digits[w];
        const start = w * half;
        const idx = Math.abs(digit) - 1;
        let sel = comp[start];
        for (let i = 1;i < half; i++)
          sel = i === idx ? comp[start + i] : sel;
        const neg = sel.negate();
        if (digit === 0)
          f = f.add(comp[start]);
        else
          p = p.add(digit < 0 ? neg : sel);
      }
      return { p, f };
    }
    getWnafPrecomputes(W, point, bits, transform) {
      let entries = this.wnafPrecomputes.get(point);
      let comp = entries?.find((entry) => entry.W === W && entry.bits === bits);
      if (!comp) {
        comp = this.buildWnafTable(point, W, bits);
        if (typeof transform === "function")
          comp = { ...comp, comp: transform(comp.comp) };
        if (!entries) {
          entries = [];
          this.wnafPrecomputes.set(point, entries);
        }
        entries.push(comp);
      }
      return comp;
    }
    assertPoint(point) {
      if (!(point instanceof this.Point))
        throw new TypeError('"point" expected Point instance, got type=' + typeof point);
    }
    validateMulInput(point, scalar) {
      this.assertPoint(point);
      if (!inRange(scalar, _1n3, this.Point.Fn.ORDER))
        throw new Error("invalid scalar");
    }
    runCT(point, n, bits, transform) {
      const W = getWindowSize(point);
      if (W === 1)
        return this.fixedWindowCT(point, n, bits);
      return this.wnafCachedCT(this.getWnafPrecomputes(W, point, bits, transform), n);
    }
    mulCT(point, scalar, transform) {
      this.validateMulInput(point, scalar);
      return this.runCT(point, scalar, this.bits, transform);
    }
    mulCTBlinded(point, scalar, transform) {
      this.validateMulInput(point, scalar);
      if (this.randomBytes === undefined)
        throw new Error("randomBytes is required for scalar blinding");
      const bits = this.Point.Fn.BITS + BLIND_BITS;
      const blind = this.randomBytes(BLIND_BYTES);
      if (!isBytes2(blind) || blind.length !== BLIND_BYTES)
        throw new Error("randomBytes returned invalid byte array");
      blind[0] = blind[0] & 63 | 128;
      const n = scalar + bytesToNumberBE(blind) * this.Point.Fn.ORDER;
      return this.runCT(point, n, bits, transform);
    }
    fixedWindowCT(point, n, bits) {
      const W = FW_WINDOW;
      const size = 1 << W;
      const mask = bitMask(W);
      const table = new Array(size);
      table[0] = this.ZERO;
      for (let i = 1;i < size; i++)
        table[i] = table[i - 1].add(point);
      const windows = Math.ceil(bits / W);
      let acc = this.ZERO;
      for (let window = windows - 1;window >= 0; window--) {
        if (window !== windows - 1)
          for (let d = 0;d < W; d++)
            acc = acc.double();
        const digit = Number(n >> BigInt(window * W) & mask);
        let sel = table[0];
        for (let i = 1;i < size; i++)
          sel = i === digit ? table[i] : sel;
        acc = acc.add(sel);
      }
      return { p: acc, f: acc };
    }
    shouldBlind(point, cofactor) {
      if (this.randomBytes === undefined)
        return false;
      if (cofactor === _1n3)
        return true;
      if (point !== this.BASE)
        return false;
      if (this.baseCanBeBlinded === undefined)
        this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
      return this.baseCanBeBlinded;
    }
    mulSecret(point, scalar, cofactor, transform) {
      return this.shouldBlind(point, cofactor) ? this.mulCTBlinded(point, scalar, transform) : this.mulCT(point, scalar, transform);
    }
    mulUnsafe(point, scalar, transform) {
      this.assertPoint(point);
      if (!isPosBig(scalar))
        throw new Error("invalid scalar");
      const W = getWindowSize(point);
      if (W === 1 || scalar >= this.Point.Fn.ORDER)
        return mulAddUnsafe(this.Point, [point], [scalar], true);
      const precomputes = this.getWnafPrecomputes(W, point, this.bits, transform);
      return this.wnafCachedCT(precomputes, scalar).p;
    }
    setWindowSize(point, W) {
      this.assertPoint(point);
      validateW(W, this.bits);
      const windows = Math.ceil((this.bits + BLIND_BITS) / W) + 1;
      validateTableBytes(windows * 2 ** (W - 1), this.Point.Fp.BYTES);
      pointWindowSizes.set(point, W);
      this.wnafPrecomputes.delete(point);
    }
    hasWindowSize(point) {
      return getWindowSize(point) !== 1;
    }
  }
  function mulAddUnsafe(c, points, scalars, allowOversized = false) {
    validatePointCons(c);
    validateMSMPoints(points, c);
    abool(allowOversized, "allowOversized");
    validateMSMScalars(scalars, c.Fn, allowOversized ? c.Fn.ORDER ** _4n2 : undefined);
    if (points.length !== scalars.length)
      throw new Error("arrays of points and scalars must have equal length");
    const tables = points.map((p) => oddMultiples(p, 4));
    const digits = scalars.map((n) => wnafDigits(n, 4));
    return wnafWalk(c.ZERO, tables, digits);
  }
  function createField(order, field, isLE) {
    if (field) {
      if (field.ORDER !== order)
        throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
      validateField(field);
      return field;
    } else {
      return Field(order, { isLE });
    }
  }
  function createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
    if (type !== "weierstrass" && type !== "edwards")
      throw new Error('expected curve type "weierstrass" or "edwards"');
    if (FpFnLE === undefined)
      FpFnLE = type === "edwards";
    if (!CURVE || typeof CURVE !== "object")
      throw new Error(`expected valid ${type} CURVE object`);
    validateObject(curveOpts);
    for (const p of ["p", "n", "h"]) {
      const val = CURVE[p];
      if (!(isPosBig(val) && val !== _0n3))
        throw new Error(`CURVE.${p} must be positive bigint`);
    }
    const Fp = createField(CURVE.p, curveOpts.Fp, FpFnLE);
    const Fn = createField(CURVE.n, curveOpts.Fn, FpFnLE);
    const _b = type === "weierstrass" ? "b" : "d";
    const params = ["Gx", "Gy", "a", _b];
    for (const p of params) {
      if (!Fp.isValid(CURVE[p]))
        throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
    }
    CURVE = Object.freeze(Object.assign({}, CURVE));
    return { CURVE, Fp, Fn };
  }
  function createKeygen(randomSecretKey, getPublicKey) {
    return function keygen(seed) {
      const secretKey = randomSecretKey(seed);
      return { secretKey, publicKey: getPublicKey(secretKey) };
    };
  }
  var _0n3, _1n3, _4n2, BLIND_BYTES = 16, BLIND_BITS = 128, FW_WINDOW = 5, TABLE_BYTES_MAX, pointWindowSizes;
  var init_curve = __esm(() => {
    init_utils2();
    init_modular();
    /*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
    _0n3 = /* @__PURE__ */ BigInt(0);
    _1n3 = /* @__PURE__ */ BigInt(1);
    _4n2 = /* @__PURE__ */ BigInt(4);
    TABLE_BYTES_MAX = /* @__PURE__ */ (() => 2 ** 31)();
    pointWindowSizes = new WeakMap;
  });

  // node_modules/@noble/curves/abstract/edwards.js
  function isEdValidXY(Fp, CURVE, x, y) {
    const x2 = Fp.sqr(x);
    const y2 = Fp.sqr(y);
    const left = Fp.add(Fp.mul(CURVE.a, x2), y2);
    const right = Fp.add(Fp.ONE, Fp.mul(CURVE.d, Fp.mul(x2, y2)));
    return Fp.eql(left, right);
  }
  function edwards(params, extraOpts = {}) {
    validateObject(extraOpts, {}, {}, "extraOpts");
    const opts = extraOpts;
    const validated = createCurveFields("edwards", params, opts, opts.FpFnLE);
    const { Fp, Fn } = validated;
    let CURVE = validated.CURVE;
    const { h: cofactor } = CURVE;
    if (FpLegendre(Fp, CURVE.a) !== 1)
      throw new Error("edwards: CURVE.a must be a square in Fp for complete addition formulas");
    if (FpLegendre(Fp, CURVE.d) !== -1)
      throw new Error("edwards: CURVE.d must be a non-square in Fp for complete addition formulas");
    validateObject(opts, {}, { uvRatio: "function", randomBytes: "function" });
    const randomBytes3 = opts.randomBytes === undefined ? randomBytes2 : opts.randomBytes;
    const MASK = _2n2 << BigInt(Fp.BYTES * 8) - _1n4;
    function isOdd(n) {
      if (!Fp.isOdd)
        throw new Error("Field does not have .isOdd()");
      return Fp.isOdd(n);
    }
    const uvRatio = opts.uvRatio === undefined ? (u, v) => {
      try {
        return { isValid: true, value: Fp.sqrt(Fp.div(u, v)) };
      } catch (e) {
        return { isValid: false, value: _0n4 };
      }
    } : opts.uvRatio;
    if (!isEdValidXY(Fp, CURVE, CURVE.Gx, CURVE.Gy))
      throw new Error("bad curve params: generator point");
    const mulA = Fp.eql(CURVE.a, Fp.neg(Fp.ONE)) ? (x) => Fp.neg(x) : Fp.eql(CURVE.a, Fp.ONE) ? (x) => x : (x) => Fp.mul(CURVE.a, x);
    function acoord(title, n, banZero = false) {
      const min = banZero ? _1n4 : _0n4;
      aInRange("coordinate " + title, n, min, MASK);
      return n;
    }
    function aedpoint(other) {
      if (!(other instanceof Point))
        throw new Error("EdwardsPoint expected");
    }

    class Point {
      static BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE, Fp.mul(CURVE.Gx, CURVE.Gy));
      static ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ONE, Fp.ZERO);
      static Fp = Fp;
      static Fn = Fn;
      X;
      Y;
      Z;
      T;
      constructor(X, Y, Z, T) {
        this.X = acoord("x", X);
        this.Y = acoord("y", Y);
        this.Z = acoord("z", Z, true);
        this.T = acoord("t", T);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      static fromAffine(p) {
        if (p instanceof Point)
          throw new Error("extended point not allowed");
        const { x, y } = p || {};
        acoord("x", x);
        acoord("y", y);
        return new Point(x, y, Fp.ONE, Fp.mul(x, y));
      }
      static fromBytes(bytes, zip215 = false) {
        const len = Fp.BYTES;
        const { a, d } = CURVE;
        bytes = copyBytes(abytes2(bytes, len, "point"));
        abool(zip215, "zip215");
        const normed = copyBytes(bytes);
        const lastByte = bytes[len - 1];
        normed[len - 1] = lastByte & ~128;
        const y = bytesToNumberLE(normed);
        const max = zip215 ? MASK : Fp.ORDER;
        aInRange("point.y", y, _0n4, max);
        const y2 = Fp.sqr(y);
        const u = Fp.sub(y2, Fp.ONE);
        const v = Fp.sub(Fp.mulN(d, y2), a);
        let { isValid, value: x } = uvRatio(u, v);
        if (!isValid)
          throw new Error("bad point: invalid y coordinate");
        const isXOdd = isOdd(x);
        const isLastByteOdd = (lastByte & 128) !== 0;
        if (!zip215 && Fp.is0(x) && isLastByteOdd)
          throw new Error("bad point: x=0 and x_0=1");
        if (isLastByteOdd !== isXOdd)
          x = Fp.neg(x);
        return Point.fromAffine({ x, y });
      }
      static fromHex(hex2, zip215 = false) {
        return Point.fromBytes(hexToBytes3(hex2), zip215);
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      precompute(windowSize = 6, isLazy = true) {
        wnaf.setWindowSize(this, windowSize);
        if (!isLazy)
          this.multiply(_2n2);
        return this;
      }
      assertValidity() {
        const p = this;
        const { a, d } = CURVE;
        if (p.is0())
          throw new Error("bad point: ZERO");
        const { X, Y, Z, T } = p;
        const X2 = Fp.sqr(X);
        const Y2 = Fp.sqr(Y);
        const Z2 = Fp.sqr(Z);
        const Z4 = Fp.sqr(Z2);
        const aX2 = Fp.mul(X2, a);
        const left = Fp.mul(Fp.add(aX2, Y2), Z2);
        const right = Fp.add(Z4, Fp.mul(d, Fp.mul(X2, Y2)));
        if (!Fp.eql(left, right))
          throw new Error("bad point: equation left != right (1)");
        const XY = Fp.mul(X, Y);
        const ZT = Fp.mul(Z, T);
        if (!Fp.eql(XY, ZT))
          throw new Error("bad point: equation left != right (2)");
      }
      equals(other) {
        aedpoint(other);
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const { X: X2, Y: Y2, Z: Z2 } = other;
        const X1Z2 = Fp.mul(X1, Z2);
        const X2Z1 = Fp.mul(X2, Z1);
        const Y1Z2 = Fp.mul(Y1, Z2);
        const Y2Z1 = Fp.mul(Y2, Z1);
        return Fp.eql(X1Z2, X2Z1) && Fp.eql(Y1Z2, Y2Z1);
      }
      is0() {
        return this.equals(Point.ZERO);
      }
      negate() {
        return new Point(Fp.neg(this.X), this.Y, this.Z, Fp.neg(this.T));
      }
      double() {
        const { X: X1, Y: Y1, Z: Z1 } = this;
        const A = Fp.sqr(X1);
        const B = Fp.sqr(Y1);
        const C = Fp.mul(Fp.sqr(Z1), _2n2);
        const D = mulA(A);
        const x1y1 = Fp.addN(X1, Y1);
        const E = Fp.sub(Fp.subN(Fp.sqr(x1y1), A), B);
        const G = Fp.addN(D, B);
        const F = Fp.subN(G, C);
        const H = Fp.subN(D, B);
        const X3 = Fp.mul(E, F);
        const Y3 = Fp.mul(G, H);
        const T3 = Fp.mul(E, H);
        const Z3 = Fp.mul(F, G);
        return new Point(X3, Y3, Z3, T3);
      }
      add(other) {
        aedpoint(other);
        const { d } = CURVE;
        const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
        const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
        const A = Fp.mul(X1, X2);
        const B = Fp.mul(Y1, Y2);
        const C = Fp.mul(Fp.mulN(T1, d), T2);
        const D = Fp.mul(Z1, Z2);
        const E = Fp.sub(Fp.subN(Fp.mulN(Fp.addN(X1, Y1), Fp.addN(X2, Y2)), A), B);
        const F = Fp.subN(D, C);
        const G = Fp.addN(D, C);
        const H = Fp.sub(B, mulA(A));
        const X3 = Fp.mul(E, F);
        const Y3 = Fp.mul(G, H);
        const T3 = Fp.mul(E, H);
        const Z3 = Fp.mul(F, G);
        return new Point(X3, Y3, Z3, T3);
      }
      subtract(other) {
        aedpoint(other);
        return this.add(other.negate());
      }
      multiply(scalar) {
        if (!Fn.isValidNot0(scalar))
          throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");
        const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
        return normalize([p, f])[0];
      }
      multiplyUnsafe(scalar) {
        if (!Fn.isValid(scalar))
          throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");
        if (scalar === _0n4)
          return Point.ZERO;
        if (this.is0() || scalar === _1n4)
          return this;
        return wnaf.mulUnsafe(this, scalar, normalize);
      }
      isSmallOrder() {
        return this.clearCofactor().is0();
      }
      isTorsionFree() {
        return wnaf.mulUnsafe(this, CURVE.n).is0();
      }
      toAffine(invertedZ) {
        const p = this;
        let iz = invertedZ;
        if (iz != null && typeof iz !== "bigint")
          throw new TypeError('"invertedZ" expected bigint, got type=' + typeof iz);
        const { X, Y, Z } = p;
        const is0 = p.is0();
        if (iz == null)
          iz = is0 ? Fp.create(_8n2) : Fp.inv(Z);
        const x = Fp.mul(X, iz);
        const y = Fp.mul(Y, iz);
        const zz = Fp.mul(Z, iz);
        if (is0)
          return { x: Fp.ZERO, y: Fp.ONE };
        if (!Fp.eql(zz, Fp.ONE))
          throw new Error("invZ was invalid");
        return { x, y };
      }
      clearCofactor() {
        if (cofactor === _1n4)
          return this;
        if (cofactor === _2n2)
          return this.double();
        if (cofactor === _4n3)
          return this.double().double();
        if (cofactor === _8n2)
          return this.double().double().double();
        return this.multiplyUnsafe(cofactor);
      }
      toBytes() {
        const { x, y } = this.toAffine();
        const bytes = Fp.toBytes(y);
        bytes[bytes.length - 1] |= isOdd(x) ? 128 : 0;
        return bytes;
      }
      toHex() {
        return bytesToHex2(this.toBytes());
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
    }
    const normalize = (points) => normalizeZ(Point, points);
    const wnaf = new ScalarMultiplier(Point, randomBytes3);
    if (wnaf.bits >= 6)
      Point.BASE.precompute(6);
    Object.freeze(Point.prototype);
    Object.freeze(Point);
    return Point;
  }
  function eddsa(Point, cHash, eddsaOpts = {}) {
    validatePointCons(Point);
    if (typeof cHash !== "function")
      throw new Error('"hash" function param is required');
    const hash = cHash;
    const opts = eddsaOpts;
    validateObject(opts, {}, {
      adjustScalarBytes: "function",
      randomBytes: "function",
      domain: "function",
      prehash: "function",
      zip215: "boolean",
      mapToCurve: "function",
      toMontgomery: "function",
      toMontgomerySecret: "function"
    });
    const { prehash } = opts;
    const { BASE, Fp, Fn } = Point;
    const outputLen = hash.outputLen;
    const expectedLen = 2 * Fp.BYTES;
    if (outputLen !== undefined) {
      asafenumber(outputLen, "hash.outputLen");
      if (outputLen !== expectedLen)
        throw new Error(`hash.outputLen must be ${expectedLen}, got ${outputLen}`);
    }
    const randomBytes3 = opts.randomBytes === undefined ? randomBytes2 : opts.randomBytes;
    const toMontgomery = opts.toMontgomery;
    const toMontgomerySecret = opts.toMontgomerySecret;
    const adjustScalarBytes = opts.adjustScalarBytes === undefined ? (bytes) => bytes : opts.adjustScalarBytes;
    const domain = opts.domain === undefined ? (data, ctx, phflag) => {
      abool(phflag, "phflag");
      if (ctx.length || phflag)
        throw new Error("Contexts/pre-hash are not supported");
      return data;
    } : opts.domain;
    function modN_LE(hash2) {
      return Fn.create(bytesToNumberLE(hash2));
    }
    function getPrivateScalar(key) {
      const len = lengths.secretKey;
      abytes2(key, lengths.secretKey, "secretKey");
      const hashed = abytes2(hash(key), 2 * len, "hashedSecretKey");
      const head2 = adjustScalarBytes(hashed.slice(0, len));
      const prefix = hashed.slice(len, 2 * len);
      const scalar = modN_LE(head2);
      return { head: head2, prefix, scalar };
    }
    function getExtendedPublicKey(secretKey) {
      const { head: head2, prefix, scalar } = getPrivateScalar(secretKey);
      const point = BASE.multiply(scalar);
      const pointBytes = point.toBytes();
      return { head: head2, prefix, scalar, point, pointBytes };
    }
    function getPublicKey(secretKey) {
      return getExtendedPublicKey(secretKey).pointBytes;
    }
    function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
      const msg = concatBytes2(...msgs);
      return modN_LE(hash(domain(msg, abytes2(context, undefined, "context"), !!prehash)));
    }
    function sign(msg, secretKey, options = {}) {
      validateObject(options, {}, {}, "options");
      msg = copyBytes(abytes2(msg, undefined, "message"));
      if (prehash)
        msg = prehash(msg);
      const { prefix, scalar, pointBytes } = getExtendedPublicKey(secretKey);
      const r = hashDomainToScalar(options.context, prefix, msg);
      const R = BASE.multiply(r).toBytes();
      const k = hashDomainToScalar(options.context, R, pointBytes, msg);
      const s = Fn.create(r + k * scalar);
      if (!Fn.isValid(s))
        throw new Error("sign failed: invalid s");
      const rs = concatBytes2(R, Fn.toBytes(s));
      return abytes2(rs, lengths.signature, "result");
    }
    const verifyOpts = {
      zip215: opts.zip215
    };
    function verify(sig, msg, publicKey, options = verifyOpts) {
      validateObject(options);
      const { context } = options;
      const zip215 = options.zip215 === undefined ? !!verifyOpts.zip215 : options.zip215;
      const len = lengths.signature;
      sig = abytes2(sig, len, "signature");
      msg = abytes2(msg, undefined, "message");
      publicKey = abytes2(publicKey, lengths.publicKey, "publicKey");
      if (zip215 !== undefined)
        abool(zip215, "zip215");
      if (prehash)
        msg = prehash(msg);
      const mid = len / 2;
      const r = sig.subarray(0, mid);
      const s = bytesToNumberLE(sig.subarray(mid, len));
      let A, R, SB;
      try {
        A = Point.fromBytes(publicKey, zip215);
        R = Point.fromBytes(r, zip215);
        SB = BASE.multiplyUnsafe(s);
      } catch (error) {
        return false;
      }
      if (!zip215 && A.isSmallOrder())
        return false;
      const k = hashDomainToScalar(context, r, publicKey, msg);
      const RkA = R.add(A.multiplyUnsafe(k));
      return RkA.subtract(SB).clearCofactor().is0();
    }
    const _size = Fp.BYTES;
    const lengths = {
      secretKey: _size,
      publicKey: _size,
      signature: 2 * _size,
      seed: _size
    };
    function randomSecretKey(seed) {
      seed = seed === undefined ? randomBytes3(lengths.seed) : seed;
      return abytes2(seed, lengths.seed, "seed");
    }
    function isValidSecretKey(key) {
      return isBytes2(key) && key.length === lengths.secretKey;
    }
    function isValidPublicKey(key, zip215) {
      try {
        return !!Point.fromBytes(key, zip215 === undefined ? verifyOpts.zip215 : zip215);
      } catch (error) {
        return false;
      }
    }
    const utils = {
      getExtendedPublicKey,
      randomSecretKey,
      isValidSecretKey,
      isValidPublicKey,
      toMontgomery(publicKey) {
        if (toMontgomery === undefined)
          throw new Error("Montgomery conversion is not supported for this curve");
        return toMontgomery(Point.fromBytes(publicKey));
      },
      toMontgomerySecret(secretKey) {
        if (toMontgomerySecret === undefined)
          throw new Error("Montgomery conversion is not supported for this curve");
        return toMontgomerySecret(secretKey);
      }
    };
    Object.freeze(lengths);
    Object.freeze(utils);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey),
      getPublicKey,
      sign,
      verify,
      utils,
      Point,
      lengths
    });
  }
  var _0n4, _1n4, _2n2, _4n3, _8n2;
  var init_edwards = __esm(() => {
    init_utils2();
    init_curve();
    init_modular();
    /*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
    _0n4 = /* @__PURE__ */ BigInt(0);
    _1n4 = /* @__PURE__ */ BigInt(1);
    _2n2 = /* @__PURE__ */ BigInt(2);
    _4n3 = /* @__PURE__ */ BigInt(4);
    _8n2 = /* @__PURE__ */ BigInt(8);
  });

  // node_modules/@noble/curves/ed25519.js
  function ed25519_pow_2_252_3(x) {
    const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
    const P = ed25519_CURVE_p;
    const x2 = x * x % P;
    const b2 = x2 * x % P;
    const b4 = pow2(b2, _2n3, P) * b2 % P;
    const b5 = pow2(b4, _1n5, P) * x % P;
    const b10 = pow2(b5, _5n2, P) * b5 % P;
    const b20 = pow2(b10, _10n, P) * b10 % P;
    const b40 = pow2(b20, _20n, P) * b20 % P;
    const b80 = pow2(b40, _40n, P) * b40 % P;
    const b160 = pow2(b80, _80n, P) * b80 % P;
    const b240 = pow2(b160, _80n, P) * b80 % P;
    const b250 = pow2(b240, _10n, P) * b10 % P;
    const pow_p_5_8 = pow2(b250, _2n3, P) * x % P;
    return { pow_p_5_8, b2 };
  }
  function adjustScalarBytes(bytes) {
    bytes[0] &= 248;
    bytes[31] &= 127;
    bytes[31] |= 64;
    return bytes;
  }
  function uvRatio(u, v) {
    const P = ed25519_CURVE_p;
    const v3 = mod(v * v * v, P);
    const v7 = mod(v3 * v3 * v, P);
    const pow3 = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
    let x = mod(u * v3 * pow3, P);
    const vx2 = mod(v * x * x, P);
    const root1 = x;
    const root2 = mod(x * ED25519_SQRT_M1, P);
    const useRoot1 = vx2 === u;
    const useRoot2 = vx2 === mod(-u, P);
    const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
    if (useRoot1)
      x = root1;
    if (useRoot2 || noRoot)
      x = root2;
    if (isNegativeLE(x, P))
      x = mod(-x, P);
    return { isValid: useRoot1 || useRoot2, value: x };
  }
  function toMontgomery(point) {
    const { y } = point;
    return Fp.toBytes(Fp.div(_1n5 + y, _1n5 - y));
  }
  function toMontgomerySecret(secretKey) {
    const size = ed25519_Point.Fp.BYTES;
    abytes(secretKey, size);
    return adjustScalarBytes(sha512(secretKey.subarray(0, size))).subarray(0, size);
  }
  function ed(opts) {
    return eddsa(ed25519_Point, sha512, Object.assign({ adjustScalarBytes, toMontgomery, toMontgomerySecret, zip215: true }, opts));
  }
  var _1n5, _2n3, _5n2, _8n3, ed25519_CURVE_p, ed25519_CURVE, ED25519_SQRT_M1, ed25519_Point, Fp, ed25519;
  var init_ed25519 = __esm(() => {
    init_sha2();
    init_utils();
    init_edwards();
    init_modular();
    /*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */
    _1n5 = /* @__PURE__ */ BigInt(1);
    _2n3 = /* @__PURE__ */ BigInt(2);
    _5n2 = /* @__PURE__ */ BigInt(5);
    _8n3 = /* @__PURE__ */ BigInt(8);
    ed25519_CURVE_p = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
    ed25519_CURVE = /* @__PURE__ */ (() => ({
      p: ed25519_CURVE_p,
      n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
      h: _8n3,
      a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
      d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
      Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
      Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
    }))();
    ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
    ed25519_Point = /* @__PURE__ */ edwards(ed25519_CURVE, { uvRatio });
    Fp = /* @__PURE__ */ (() => ed25519_Point.Fp)();
    ed25519 = /* @__PURE__ */ ed({});
  });

  // node_modules/@action-state-group/cll/dist/chunk-L6ZLKNEI.js
  function decodeCheckpointStatement(cose) {
    if (cose.length < 2 || cose.length > limits.checkpointPayload || cose[0] !== 210)
      return;
    const items = decode(cose.subarray(1), {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
      useMaps: true
    });
    if (!Array.isArray(items) || items.length !== 4 || !(items[0] instanceof Uint8Array) || !(items[1] instanceof Map) || items[1].size !== 0 || !(items[2] instanceof Uint8Array) || !(items[3] instanceof Uint8Array))
      return;
    const headers = decode(items[0], {
      allowIndefinite: false,
      useMaps: true
    });
    if (!(headers instanceof Map))
      return;
    const kid = headers.get(4);
    const cwt = headers.get(15);
    if (headers.size !== 4 || headers.get(1) !== -8 || headers.get(3) !== CHECKPOINT_CONTENT_TYPE || !(kid instanceof Uint8Array) || kid.length !== 32 || !(cwt instanceof Map) || cwt.size !== 2)
      return;
    const logId = cwt.get(1);
    const subject = cwt.get(2);
    if (typeof logId !== "string" || typeof subject !== "string")
      return;
    validateIdentifier(logId);
    const claims = decode(items[2], {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
      useMaps: true
    });
    if (!(claims instanceof Map) || !bytesEqual(encodeCanonical(claims), items[2]))
      return;
    const allowedClaims = /* @__PURE__ */ new Set([
      "kind",
      "log_size",
      "commitment",
      "prev_size",
      "prev_commitment",
      "issued_at",
      "cadence",
      "consistency_proof"
    ]);
    if (claims.size < 6 || claims.size > 8 || [...claims.keys()].some((key) => typeof key !== "string" || !allowedClaims.has(key)) || claims.get("kind") !== "cll-checkpoint")
      return;
    return {
      items,
      kid,
      logId,
      subject,
      claims
    };
  }
  async function checkpointRejectionFieldWith(crypto, cose) {
    try {
      const statement = decodeCheckpointStatement(cose);
      if (statement === undefined)
        return;
      const issuedAt = statement.claims.get("issued_at");
      if (typeof issuedAt === "string" && isRfc3339(issuedAt))
        return;
      const { items, kid } = statement;
      return await crypto.verifyEd25519(kid, signatureMessage(items), items[3]) === true ? "issued_at" : undefined;
    } catch {
      return;
    }
  }
  async function verifyCheckpointWith(crypto, cose) {
    try {
      const statement = decodeCheckpointStatement(cose);
      if (statement === undefined)
        return false;
      const { items, kid, logId, subject, claims } = statement;
      const logSize = claims.get("log_size");
      const previousSize = claims.get("prev_size");
      const issuedAt = claims.get("issued_at");
      if (!Number.isSafeInteger(logSize) || logSize < 1 || !Number.isSafeInteger(previousSize) || previousSize < 0 || previousSize >= logSize || typeof issuedAt !== "string" || !isRfc3339(issuedAt) || subject !== logId && subject !== `${logId}#${logSize}`)
        return false;
      const decodePeaks = (value) => {
        if (!(value instanceof Uint8Array))
          return;
        const decoded = decode(value, {
          allowIndefinite: false,
          coerceUndefinedToNull: false
        });
        if (!Array.isArray(decoded) || decoded.some((peak) => !(peak instanceof Uint8Array) || peak.length !== 32) || !bytesEqual(encodeCanonical(decoded), value))
          return;
        return decoded;
      };
      const peaks = decodePeaks(claims.get("commitment"));
      if (peaks === undefined)
        return false;
      const leaves = leafCount(BigInt(logSize));
      if (leaves === undefined)
        return false;
      let peakCount = 0;
      for (let value = leaves;value !== 0n; value >>= 1n)
        peakCount += Number(value & 1n);
      if (peaks.length !== peakCount)
        return false;
      const previousCommitment = claims.get("prev_commitment");
      if (!(previousCommitment instanceof Uint8Array))
        return false;
      if (previousSize === 0) {
        if (previousCommitment.length !== 0 || claims.has("consistency_proof"))
          return false;
      } else {
        const previousPeaks = decodePeaks(previousCommitment);
        const proof = claims.get("consistency_proof");
        if (previousPeaks === undefined || !(proof instanceof Map))
          return false;
        const sizeA = proof.get("size_a");
        const sizeB = proof.get("size_b");
        const oldPeaks = proof.get("old_peaks");
        const witness = proof.get("witness");
        const newPeaks = proof.get("new_peaks");
        if (proof.size !== 5 || sizeA !== previousSize || sizeB !== logSize || !Array.isArray(oldPeaks) || !Array.isArray(newPeaks) || !Array.isArray(witness) || oldPeaks.some((peak) => !(peak instanceof Uint8Array) || peak.length !== 32) || newPeaks.some((peak) => !(peak instanceof Uint8Array) || peak.length !== 32) || witness.some((path2) => !Array.isArray(path2) || path2.some((hash) => !(hash instanceof Uint8Array) || hash.length !== 32)) || !bytesEqual(encodeCanonical(oldPeaks), encodeCanonical(previousPeaks)) || !bytesEqual(encodeCanonical(newPeaks), encodeCanonical(peaks)) || !await verifyConsistency(crypto.hash, await rootFromPeaks(crypto.hash, previousPeaks), await rootFromPeaks(crypto.hash, peaks), {
          oldSize: BigInt(previousSize),
          newSize: BigInt(logSize),
          oldPeaks,
          witness,
          newPeaks
        }))
          return false;
      }
      if (claims.has("cadence")) {
        const cadence = claims.get("cadence");
        if (!Number.isSafeInteger(cadence) || cadence < 1)
          return false;
      }
      return await crypto.verifyEd25519(kid, signatureMessage(items), items[3]) === true;
    } catch {
      return false;
    }
  }
  async function checkpointMetadataWith(crypto, cose) {
    if (!await verifyCheckpointWith(crypto, cose))
      return;
    const items = decode(cose.subarray(1), {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
      useMaps: true
    });
    const headers = decode(items[0], {
      allowIndefinite: false,
      useMaps: true
    });
    const claims = decode(items[2], {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
      useMaps: true
    });
    const decodeCommittedPeaks = (value) => decode(value, {
      allowIndefinite: false,
      coerceUndefinedToNull: false
    });
    const cwt = headers.get(15);
    const previousSize = BigInt(claims.get("prev_size"));
    const previousCommitment = claims.get("prev_commitment");
    const peaks = decodeCommittedPeaks(claims.get("commitment"));
    const previousPeaks = previousSize === 0n ? [] : decodeCommittedPeaks(previousCommitment);
    return {
      logId: cwt.get(1),
      size: BigInt(claims.get("log_size")),
      peaks,
      previousSize,
      previousPeaks,
      root: toHex2(await rootFromPeaks(crypto.hash, peaks)),
      previousRoot: previousSize === 0n ? "" : toHex2(await rootFromPeaks(crypto.hash, previousPeaks)),
      keyId: toHex2(headers.get(4)),
      timestamp: claims.get("issued_at"),
      ...claims.has("cadence") ? { cadence: claims.get("cadence") } : {}
    };
  }
  function verifyEd25519(publicKey, message, signature) {
    if (publicKey.length !== 32 || signature.length !== 64)
      return false;
    const r = signature.subarray(0, 32);
    const s = littleEndian(signature.subarray(32));
    if (s >= Point.Fn.ORDER)
      return false;
    let a;
    let rPoint;
    try {
      a = Point.fromBytes(publicKey, false);
      rPoint = Point.fromBytes(r, false);
    } catch {
      return false;
    }
    if (a.isSmallOrder() || rPoint.isSmallOrder())
      return false;
    const digest = new Uint8Array(64 + message.length);
    digest.set(r);
    digest.set(publicKey, 32);
    digest.set(message, 64);
    const k = littleEndian(sha512(digest)) % Point.Fn.ORDER;
    return Point.BASE.multiplyUnsafe(s).equals(rPoint.add(a.multiplyUnsafe(k)));
  }
  var CHECKPOINT_CONTENT_TYPE = "application/cll-checkpoint+cbor", encodeCanonical = (value) => encode(value, rfc8949EncodeOptions), toHex2 = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(""), bytesEqual = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]), formatTime = (value) => {
    if (value instanceof Date) {
      if (Number.isNaN(value.valueOf()))
        throw new CllError("invalid", "invalid checkpoint timestamp");
      return value.toISOString().replace(/\.000Z$/u, "Z").replace(/(\.\d*?[1-9])0+Z$/u, "$1Z");
    }
    const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/u.exec(value);
    if (match === null)
      throw new CllError("invalid", "invalid checkpoint timestamp");
    const fraction = (match[2] ?? "").padEnd(9, "0");
    const parsed = /* @__PURE__ */ new Date(`${match[1]}.${fraction.slice(0, 3)}${match[3]}`);
    if (Number.isNaN(parsed.valueOf()))
      throw new CllError("invalid", "invalid checkpoint timestamp");
    const trimmed = fraction.replace(/0+$/u, "");
    return `${parsed.toISOString().slice(0, 19)}${trimmed === "" ? "" : `.${trimmed}`}Z`;
  }, isRfc3339 = (value) => {
    const match = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/u.exec(value);
    if (match === null)
      return false;
    const [year, month, day, hour, minute, second] = match.slice(1, 7).map(Number);
    const date = /* @__PURE__ */ new Date(0);
    date.setUTCFullYear(year, month - 1, day);
    if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59)
      return false;
    try {
      formatTime(`${value.slice(0, 19)}${match[7] === undefined ? "" : `.${match[7].slice(0, 9)}`}${match[8]}`);
      return true;
    } catch {
      return false;
    }
  }, signatureMessage = (items) => encodeCanonical(["Signature1", items[0], new Uint8Array, items[2]]), Point, littleEndian = (bytes) => {
    let value = 0n;
    for (let i = bytes.length - 1;i >= 0; i -= 1)
      value = value << 8n | BigInt(bytes[i]);
    return value;
  };
  var init_chunk_L6ZLKNEI = __esm(() => {
    init_chunk_JR35ZH2C();
    init_chunk_X2Y6VH3Q();
    init_cborg();
    init_ed25519();
    init_sha2();
    ({ Point } = ed25519);
  });

  // node_modules/@action-state-group/cll/dist/browser.js
  var exports_browser = {};
  __export(exports_browser, {
    verifyRange: () => verifyRange2,
    verifyInclusionValue: () => verifyInclusionValue2,
    verifyHexInclusion: () => verifyHexInclusion2,
    verifyConsistency: () => verifyConsistency2,
    verifyCheckpoint: () => verifyCheckpoint,
    rootFromPeaks: () => rootFromPeaks2,
    rangeProof: () => rangeProof,
    leafCount: () => leafCount,
    inclusionProof: () => inclusionProof,
    consistencyProof: () => consistencyProof,
    commitmentObject: () => commitmentObject,
    checkpointRejectionField: () => checkpointRejectionField,
    checkpointMetadata: () => checkpointMetadata,
    MmrTree: () => MmrTree2,
    CHECKPOINT_CONTENT_TYPE: () => CHECKPOINT_CONTENT_TYPE
  });
  function sha2562(data) {
    const length = data.length;
    const blocks = Math.ceil((length + 9) / 64);
    const message = new Uint8Array(blocks * 64);
    message.set(data);
    message[length] = 128;
    const view = new DataView(message.buffer);
    view.setUint32(message.length - 8, Math.floor(length / 536870912));
    view.setUint32(message.length - 4, length << 3 >>> 0);
    const h = H02.slice();
    const w = new Uint32Array(64);
    for (let block = 0;block < blocks; block += 1) {
      for (let t = 0;t < 16; t += 1)
        w[t] = view.getUint32(block * 64 + t * 4);
      for (let t = 16;t < 64; t += 1) {
        const a2 = w[t - 15];
        const b2 = w[t - 2];
        const s0 = rotr3(a2, 7) ^ rotr3(a2, 18) ^ a2 >>> 3;
        const s1 = rotr3(b2, 17) ^ rotr3(b2, 19) ^ b2 >>> 10;
        w[t] = w[t - 16] + s0 + w[t - 7] + s1 >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let t = 0;t < 64; t += 1) {
        const s1 = rotr3(e, 6) ^ rotr3(e, 11) ^ rotr3(e, 25);
        const ch = e & f ^ ~e & g;
        const t1 = hh + s1 + ch + K2[t] + w[t] >>> 0;
        const s0 = rotr3(a, 2) ^ rotr3(a, 13) ^ rotr3(a, 22);
        const maj = a & b ^ a & c ^ b & c;
        const t2 = s0 + maj >>> 0;
        hh = g;
        g = f;
        f = e;
        e = d + t1 >>> 0;
        d = c;
        c = b;
        b = a;
        a = t1 + t2 >>> 0;
      }
      h[0] = h[0] + a >>> 0;
      h[1] = h[1] + b >>> 0;
      h[2] = h[2] + c >>> 0;
      h[3] = h[3] + d >>> 0;
      h[4] = h[4] + e >>> 0;
      h[5] = h[5] + f >>> 0;
      h[6] = h[6] + g >>> 0;
      h[7] = h[7] + hh >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    h.forEach((word, i) => outView.setUint32(i * 4, word));
    return out;
  }
  var K2, H02, rotr3 = (x, n) => x >>> n | x << 32 - n, join = (...parts) => {
    const value = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      value.set(part, offset);
      offset += part.length;
    }
    return value;
  }, hash = async (...parts) => {
    const subtle = globalThis.crypto?.subtle;
    return typeof subtle?.digest === "function" ? new Uint8Array(await subtle.digest("SHA-256", join(...parts))) : sha2562(join(...parts));
  }, MmrTree2, rootFromPeaks2 = (peaks) => rootFromPeaks(hash, peaks), verifyInclusionValue2 = (root, size, leafIndex, value, proof) => verifyInclusionValue(hash, root, size, leafIndex, value, proof), verifyHexInclusion2 = (root, size, leafIndex, identity, proof) => verifyHexInclusion(hash, root, size, leafIndex, identity, proof), verifyConsistency2 = (oldRoot, newRoot, proof) => verifyConsistency(hash, oldRoot, newRoot, proof), verifyRange2 = (root, size, fromIndex, toIndex, bodyDigests, proof) => verifyRange(hash, root, size, fromIndex, toIndex, bodyDigests, proof), checkpointCrypto, checkpointRejectionField = (cose) => checkpointRejectionFieldWith(checkpointCrypto, cose), verifyCheckpoint = (cose) => verifyCheckpointWith(checkpointCrypto, cose), checkpointMetadata = (cose) => checkpointMetadataWith(checkpointCrypto, cose);
  var init_browser = __esm(() => {
    init_chunk_L6ZLKNEI();
    init_chunk_JR35ZH2C();
    init_chunk_X2Y6VH3Q();
    K2 = new Uint32Array([
      1116352408,
      1899447441,
      3049323471,
      3921009573,
      961987163,
      1508970993,
      2453635748,
      2870763221,
      3624381080,
      310598401,
      607225278,
      1426881987,
      1925078388,
      2162078206,
      2614888103,
      3248222580,
      3835390401,
      4022224774,
      264347078,
      604807628,
      770255983,
      1249150122,
      1555081692,
      1996064986,
      2554220882,
      2821834349,
      2952996808,
      3210313671,
      3336571891,
      3584528711,
      113926993,
      338241895,
      666307205,
      773529912,
      1294757372,
      1396182291,
      1695183700,
      1986661051,
      2177026350,
      2456956037,
      2730485921,
      2820302411,
      3259730800,
      3345764771,
      3516065817,
      3600352804,
      4094571909,
      275423344,
      430227734,
      506948616,
      659060556,
      883997877,
      958139571,
      1322822218,
      1537002063,
      1747873779,
      1955562222,
      2024104815,
      2227730452,
      2361852424,
      2428436474,
      2756734187,
      3204031479,
      3329325298
    ]);
    H02 = [
      1779033703,
      3144134277,
      1013904242,
      2773480762,
      1359893119,
      2600822924,
      528734635,
      1541459225
    ];
    MmrTree2 = class extends MmrTree {
      constructor(nodes = []) {
        super(hash, nodes);
      }
    };
    checkpointCrypto = {
      hash,
      verifyEd25519: async (publicKey, message, signature) => verifyEd25519(publicKey, message, signature)
    };
  });

  // node_modules/@action-state-group/agent-action-capsule/dist/producer-envelope-wire.js
  var encoder = new TextEncoder;
  var CONTENT_TYPE = "application/agent-action-capsule-id";
  var hex64 = /^[0-9a-f]{64}$/u;
  function concat(...parts) {
    const result = new Uint8Array(parts.reduce((length, part) => length + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      result.set(part, offset);
      offset += part.length;
    }
    return result;
  }
  function hexToBytes(value) {
    const result = new Uint8Array(value.length / 2);
    for (let i = 0;i < result.length; i += 1)
      result[i] = Number.parseInt(value.slice(i * 2, i * 2 + 2), 16);
    return result;
  }
  function equalBytes(left, right) {
    return left.length === right.length && left.every((byte, index) => byte === right[index]);
  }
  function head(major, length) {
    if (length < 24)
      return Uint8Array.of(major << 5 | length);
    if (length < 256)
      return Uint8Array.of(major << 5 | 24, length);
    if (length < 65536)
      return Uint8Array.of(major << 5 | 25, length >>> 8, length & 255);
    if (length <= 4294967295)
      return Uint8Array.of(major << 5 | 26, length >>> 24, length >>> 16 & 255, length >>> 8 & 255, length & 255);
    throw new RangeError("CBOR value too large");
  }
  function bstr(value) {
    return concat(head(2, value.length), value);
  }
  function tstr(value) {
    const bytes = encoder.encode(value);
    return concat(head(3, bytes.length), bytes);
  }
  function array(parts) {
    return concat(head(4, parts.length), ...parts);
  }
  function producerEnvelopeSigningBytes(protectedBytes, payload) {
    return array([
      tstr("Signature1"),
      bstr(protectedBytes),
      bstr(new Uint8Array),
      bstr(payload)
    ]);
  }
  var spkiPrefix = hexToBytes("302a300506032b6570032100");
  function producerPublicKeySpki(publicKey) {
    return concat(spkiPrefix, publicKey);
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/nesting.js
  var MAX_NESTING_DEPTH = 128;
  function nestedTooDeep(value) {
    const stack = [[value, 0]];
    while (stack.length !== 0) {
      const [node, depth] = stack.pop();
      let children;
      if (Array.isArray(node))
        children = node;
      else if (node !== null && typeof node === "object" && !(node instanceof JsonNumber))
        children = Object.values(node);
      else
        continue;
      if (depth >= MAX_NESTING_DEPTH)
        return true;
      for (const child of children)
        stack.push([child, depth + 1]);
    }
    return false;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/sha256.js
  var K = new Uint32Array([
    1116352408,
    1899447441,
    3049323471,
    3921009573,
    961987163,
    1508970993,
    2453635748,
    2870763221,
    3624381080,
    310598401,
    607225278,
    1426881987,
    1925078388,
    2162078206,
    2614888103,
    3248222580,
    3835390401,
    4022224774,
    264347078,
    604807628,
    770255983,
    1249150122,
    1555081692,
    1996064986,
    2554220882,
    2821834349,
    2952996808,
    3210313671,
    3336571891,
    3584528711,
    113926993,
    338241895,
    666307205,
    773529912,
    1294757372,
    1396182291,
    1695183700,
    1986661051,
    2177026350,
    2456956037,
    2730485921,
    2820302411,
    3259730800,
    3345764771,
    3516065817,
    3600352804,
    4094571909,
    275423344,
    430227734,
    506948616,
    659060556,
    883997877,
    958139571,
    1322822218,
    1537002063,
    1747873779,
    1955562222,
    2024104815,
    2227730452,
    2361852424,
    2428436474,
    2756734187,
    3204031479,
    3329325298
  ]);
  var H0 = [
    1779033703,
    3144134277,
    1013904242,
    2773480762,
    1359893119,
    2600822924,
    528734635,
    1541459225
  ];
  var rotr = (x, n) => x >>> n | x << 32 - n;
  function sha256(data) {
    const length = data.length;
    const blocks = Math.ceil((length + 9) / 64);
    const message = new Uint8Array(blocks * 64);
    message.set(data);
    message[length] = 128;
    const view = new DataView(message.buffer);
    view.setUint32(message.length - 8, Math.floor(length / 536870912));
    view.setUint32(message.length - 4, length << 3 >>> 0);
    const h = H0.slice();
    const w = new Uint32Array(64);
    for (let block = 0;block < blocks; block += 1) {
      for (let t = 0;t < 16; t += 1)
        w[t] = view.getUint32(block * 64 + t * 4);
      for (let t = 16;t < 64; t += 1) {
        const a2 = w[t - 15];
        const b2 = w[t - 2];
        const s0 = rotr(a2, 7) ^ rotr(a2, 18) ^ a2 >>> 3;
        const s1 = rotr(b2, 17) ^ rotr(b2, 19) ^ b2 >>> 10;
        w[t] = w[t - 16] + s0 + w[t - 7] + s1 >>> 0;
      }
      let [a, b, c, d, e, f, g, hh] = h;
      for (let t = 0;t < 64; t += 1) {
        const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = e & f ^ ~e & g;
        const t1 = hh + s1 + ch + K[t] + w[t] >>> 0;
        const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = a & b ^ a & c ^ b & c;
        const t2 = s0 + maj >>> 0;
        hh = g;
        g = f;
        f = e;
        e = d + t1 >>> 0;
        d = c;
        c = b;
        b = a;
        a = t1 + t2 >>> 0;
      }
      h[0] = h[0] + a >>> 0;
      h[1] = h[1] + b >>> 0;
      h[2] = h[2] + c >>> 0;
      h[3] = h[3] + d >>> 0;
      h[4] = h[4] + e >>> 0;
      h[5] = h[5] + f >>> 0;
      h[6] = h[6] + g >>> 0;
      h[7] = h[7] + hh >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    h.forEach((word, i) => outView.setUint32(i * 4, word));
    return out;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/json.js
  var utf8 = new TextDecoder("utf-8", { fatal: true });
  var encoder2 = new TextEncoder;
  var numberToken = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/;

  class JsonNumber {
    raw;
    constructor(raw) {
      this.raw = raw;
    }
  }

  class JcsFloatError extends TypeError {
    path;
    constructor(path) {
      super(`float at ${path}`);
      this.path = path;
      this.name = "TypeError";
    }
  }

  class JcsUnsafeIntegerError extends TypeError {
    path;
    constructor(path) {
      super(`unsafe integer at ${path}`);
      this.path = path;
      this.name = "TypeError";
    }
  }
  function asJsonObject(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof JsonNumber) ? value : undefined;
  }
  function isHex64(value) {
    return typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
  }
  function setMember(target, key, value) {
    Object.defineProperty(target, key, {
      value,
      writable: true,
      enumerable: true,
      configurable: true
    });
  }
  function decodeStrictJson(input, options = {}) {
    let text;
    try {
      text = typeof input === "string" ? input : utf8.decode(input);
    } catch (error) {
      throw new SyntaxError(`invalid UTF-8: ${String(error)}`);
    }
    let offset = 0;
    const ws = () => {
      while (text[offset] === " " || text[offset] === "\t" || text[offset] === `
` || text[offset] === "\r")
        offset += 1;
    };
    const parse = (depth) => {
      ws();
      const c = text[offset];
      if (c === '"')
        return parseString();
      if ((c === "{" || c === "[") && depth >= MAX_NESTING_DEPTH)
        throw new SyntaxError(`JSON nesting exceeds ${MAX_NESTING_DEPTH}`);
      if (c === "{") {
        offset += 1;
        const value2 = {};
        const seen = new Set;
        ws();
        if (text[offset] === "}") {
          offset += 1;
          return value2;
        }
        while (true) {
          ws();
          if (text[offset] !== '"')
            throw new SyntaxError(`object name expected at byte ${offset}`);
          const key = parseString();
          if (seen.has(key) && !options.lastDuplicateWins)
            throw new SyntaxError(`duplicate object name ${JSON.stringify(key)}`);
          seen.add(key);
          ws();
          if (text[offset] !== ":")
            throw new SyntaxError(`':' expected at byte ${offset}`);
          offset += 1;
          setMember(value2, key, parse(depth + 1));
          ws();
          if (text[offset] === "}") {
            offset += 1;
            return value2;
          }
          if (text[offset] !== ",")
            throw new SyntaxError(`',' expected at byte ${offset}`);
          offset += 1;
        }
      }
      if (c === "[") {
        offset += 1;
        const value2 = [];
        ws();
        if (text[offset] === "]") {
          offset += 1;
          return value2;
        }
        while (true) {
          value2.push(parse(depth + 1));
          ws();
          if (text[offset] === "]") {
            offset += 1;
            return value2;
          }
          if (text[offset] !== ",")
            throw new SyntaxError(`',' expected at byte ${offset}`);
          offset += 1;
        }
      }
      for (const [token, value2] of [
        ["true", true],
        ["false", false],
        ["null", null]
      ]) {
        if (text.startsWith(token, offset)) {
          offset += token.length;
          return value2;
        }
      }
      const match = numberToken.exec(text.slice(offset));
      if (match !== null) {
        offset += match[0].length;
        return new JsonNumber(match[0]);
      }
      throw new SyntaxError(`JSON value expected at byte ${offset}`);
    };
    const parseString = () => {
      const start = offset;
      offset += 1;
      while (offset < text.length) {
        const c = text[offset];
        if (c === '"') {
          offset += 1;
          const value2 = JSON.parse(text.slice(start, offset));
          for (let i = 0;i < value2.length; i += 1) {
            const unit = value2.charCodeAt(i);
            if (unit >= 55296 && unit <= 56319) {
              const next = value2.charCodeAt(++i);
              if (!(next >= 56320 && next <= 57343))
                throw new SyntaxError("unpaired high surrogate");
            } else if (unit >= 56320 && unit <= 57343)
              throw new SyntaxError("unpaired low surrogate");
          }
          return value2;
        }
        if (c === "\\") {
          offset += 2;
          continue;
        }
        if (c === undefined || c.charCodeAt(0) < 32)
          throw new SyntaxError(`invalid JSON string at byte ${offset}`);
        offset += 1;
      }
      throw new SyntaxError("unterminated JSON string");
    };
    const value = parse(0);
    ws();
    if (offset !== text.length)
      throw new SyntaxError(`trailing data at byte ${offset}`);
    return value;
  }
  function assertString(value) {
    for (let i = 0;i < value.length; i += 1) {
      const unit = value.charCodeAt(i);
      if (unit >= 55296 && unit <= 56319) {
        const next = value.charCodeAt(++i);
        if (!(next >= 56320 && next <= 57343))
          throw new TypeError("unpaired high surrogate");
      } else if (unit >= 56320 && unit <= 57343)
        throw new TypeError("unpaired low surrogate");
    }
  }
  function renderString(value) {
    assertString(value);
    return JSON.stringify(value);
  }
  function render(value, path, seen, depth) {
    if (value === null)
      return "null";
    if (typeof value === "boolean")
      return value ? "true" : "false";
    if (typeof value === "string")
      return renderString(value);
    if (value instanceof JsonNumber) {
      if (/[.eE]/u.test(value.raw))
        throw new JcsFloatError(path);
      const integer = BigInt(value.raw);
      if (integer > BigInt(Number.MAX_SAFE_INTEGER) || integer < BigInt(Number.MIN_SAFE_INTEGER))
        throw new JcsUnsafeIntegerError(path);
      return integer === 0n ? "0" : value.raw;
    }
    if (typeof value === "number") {
      if (!Number.isFinite(value) || !Number.isInteger(value))
        throw new JcsFloatError(path);
      if (!Number.isSafeInteger(value))
        throw new JcsUnsafeIntegerError(path);
      return Object.is(value, -0) ? "0" : String(value);
    }
    if (typeof value !== "object" || value === undefined)
      throw new TypeError(`unsupported JSON value at ${path}`);
    if (depth >= MAX_NESTING_DEPTH)
      throw new TypeError(`JSON nesting exceeds ${MAX_NESTING_DEPTH}`);
    if (seen.has(value))
      throw new TypeError(`cyclic JSON value at ${path}`);
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        for (let i = 0;i < value.length; i += 1)
          if (!(i in value))
            throw new TypeError(`sparse array at ${path}[${i}]`);
        return `[${value.map((item, i) => render(item, `${path}[${i}]`, seen, depth + 1)).join(",")}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null)
        throw new TypeError(`non-plain object at ${path}`);
      const record = value;
      const keys = Object.keys(record).sort();
      return `{${keys.map((key) => `${renderString(key)}:${render(record[key], `${path}.${key}`, seen, depth + 1)}`).join(",")}}`;
    } finally {
      seen.delete(value);
    }
  }
  function jcs(value) {
    return encoder2.encode(render(value, "$", new Set, 0));
  }

  class Sha256UnavailableError extends Error {
    constructor() {
      super("no SHA-256 implementation is available in this runtime");
      this.name = "Sha256UnavailableError";
    }
  }
  var sha256Fallback = true;
  function webCrypto() {
    const subtle = globalThis.crypto?.subtle;
    return typeof subtle?.digest === "function" ? subtle : undefined;
  }
  function digestCapability() {
    if (webCrypto() !== undefined)
      return "webcrypto";
    return sha256Fallback ? "fallback" : "none";
  }
  var PROBE_KEY = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
  var ed25519Probes = new WeakMap;
  async function probeEd25519() {
    const subtle = webCrypto();
    if (subtle === undefined)
      return false;
    let supported = ed25519Probes.get(subtle);
    if (supported === undefined) {
      try {
        await subtle.importKey("spki", producerPublicKeySpki(hexToBytes(PROBE_KEY)), { name: "Ed25519" }, false, ["verify"]);
        supported = true;
      } catch (error) {
        supported = error?.name !== "NotSupportedError";
      }
      ed25519Probes.set(subtle, supported);
    }
    return supported;
  }
  var mldsaProbes = new WeakMap;
  async function sha256Hex(value) {
    const subtle = webCrypto();
    let digest;
    if (subtle !== undefined)
      digest = new Uint8Array(await subtle.digest("SHA-256", value));
    else if (sha256Fallback)
      digest = sha256(value);
    else
      throw new Sha256UnavailableError;
    return Array.from(digest, (byte) => byte.toString(16).padStart(2, "0")).join("");
  }
  async function jsonDigest(value) {
    return sha256Hex(jcs(value));
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/references.js
  var RETENTION_STRING_MEMBERS = [
    "declarant",
    "retained_until",
    "not_retained_after"
  ];
  function retentionFindings(raw, path, add) {
    const retention = asJsonObject(raw);
    if (retention === undefined) {
      add("field_not_object", `${path} MUST be a JSON object when present (§5.5.5)`, 1);
      return;
    }
    for (const field of RETENTION_STRING_MEMBERS) {
      const present = Object.hasOwn(retention, field);
      if (field === "declarant" && (!present || retention[field] === null))
        add("missing_required_field", `${path}.declarant is REQUIRED (§5.5.5)`, 1);
      else if (present && typeof retention[field] !== "string")
        add("field_not_string", `${path}.${field} MUST be a string when present (§5.5.5)`, 1);
    }
    if (!Object.hasOwn(retention, "retained_until") && !Object.hasOwn(retention, "not_retained_after"))
      add("retention_empty", `${path} MUST carry retained_until or not_retained_after (§5.5.5)`, 1);
  }
  function referenceFindings(capsule, purposes) {
    if (capsule.format_version !== "4")
      return [];
    if (!("references" in capsule))
      return [];
    const findings = [];
    const add = (code, detail, check, severity = "error") => {
      findings.push({ code, detail, check, severity });
    };
    if (!Array.isArray(capsule.references)) {
      add("references_malformed", "references MUST be an array (§5.5.5)", 1);
      return findings;
    }
    const parent = asJsonObject(capsule.chain)?.parent_capsule_id;
    for (const [i, raw] of capsule.references.entries()) {
      const path = `references[${i}]`;
      const ref = asJsonObject(raw);
      if (ref === undefined) {
        add("reference_malformed", `${path} MUST be an object (§5.5.5)`, 1);
        continue;
      }
      let wellFormed = true;
      for (const field of ["type", "digest_alg", "digest"]) {
        if (typeof ref[field] !== "string" || ref[field] === "") {
          wellFormed = false;
          add("reference_malformed", `${path}.${field} MUST be a non-empty string (§5.5.5)`, 1);
        }
      }
      if (ref.type === "agent-action-capsule" && ref.digest_alg === "SHA-256") {
        if (typeof ref.digest === "string" && ref.digest !== "" && !isHex64(ref.digest)) {
          add("reference_malformed", `${path}.digest MUST be an AAC Capsule ID for agent-action-capsule/SHA-256 (§5.5.5)`, 1);
        }
        if (typeof parent === "string" && parent !== "" && ref.digest === parent) {
          add("reference_duplicates_chain_parent", `${path} duplicates chain.parent_capsule_id (§5.5.5)`, 6);
        }
      }
      if (wellFormed && ref.type !== "agent-action-capsule") {
        add("reference_type_unresolved", `${path}.type is not agent-action-capsule, the one artifact type this verifier accepts; Unresolved (cause: context), informational, not rejected (§5.5.5)`, 8, "info");
      }
      if ("citation_purpose" in ref) {
        if (typeof ref.citation_purpose !== "string" || ref.citation_purpose === "") {
          add("reference_malformed", `${path}.citation_purpose MUST be a non-empty string (§5.5.5)`, 1);
        } else if (!purposes.has(ref.citation_purpose)) {
          add("unknown_registry_value", `${path}.citation_purpose is not seeded; informational, not rejected (§12)`, 8, "info");
        }
      }
      if (ref.retention !== undefined)
        retentionFindings(ref.retention, `${path}.retention`, add);
      if ("log_coordinates" in ref) {
        const coordinates = asJsonObject(ref.log_coordinates);
        if (coordinates === undefined) {
          add("reference_log_coordinates_malformed", `${path}.log_coordinates MUST be an object (§5.5.5)`, 1);
          continue;
        }
        for (const field of ["log_id", "leaf_index", "inclusion_proof"]) {
          if (!(field in coordinates) || coordinates[field] === null) {
            add("reference_log_coordinates_malformed", `${path}.log_coordinates requires ${field} (§5.5.5)`, 1);
          }
        }
      }
    }
    return findings;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/registries.js
  var registries = Object.freeze({
    verdict_class: new Set([
      "executed",
      "blocked",
      "hitl_dispatched",
      "denied",
      "timeout",
      "errored",
      "engine_failure",
      "deferred",
      "needs_decision",
      "expired",
      "escalated",
      "resolved",
      "epoch_boundary"
    ]),
    "disposition.decision": new Set([
      "accept",
      "reject",
      "needs_input",
      "deferred"
    ]),
    "effect.type": new Set([
      "write_order",
      "send_payment",
      "inference_completion"
    ]),
    irreversibility_class: new Set([
      "two_way",
      "one_way_recoverable",
      "one_way_consequential",
      "one_way_terminal"
    ]),
    effect_attestation: new Set([
      "gate_executed",
      "runtime_claimed",
      "host_served_observed"
    ]),
    "chain.relation": new Set([
      "follows",
      "confirms",
      "supersedes",
      "epoch_opens",
      "duplicates"
    ]),
    citation_purpose: new Set([
      "acted_on",
      "responds_to",
      "ran_under",
      "corroborates_source_time",
      "counterparty_half",
      "counterparty_inclusion",
      "checkpoint_equivocation"
    ])
  });
  var disclosureEligibleFields = Object.freeze({
    agent_input: "model_attestation.compute_attestation.agent_input_digest",
    agent_output: "model_attestation.compute_attestation.agent_output_digest"
  });

  // node_modules/@action-state-group/agent-action-capsule/dist/verify.js
  var object = asJsonObject;
  async function computeCapsuleId(capsule) {
    if (capsule.format_version !== "4")
      throw new TypeError('format_version must be "4"');
    if (!("canonicalization_id" in capsule))
      throw new TypeError("canonicalization_id is required");
    const copy = {};
    const declared = capsule.canonicalization_id;
    if (declared !== undefined && typeof declared !== "string")
      throw new TypeError("canonicalization_id must be a string");
    if (declared !== undefined && declared !== "jcs")
      throw new TypeError(`unsupported canonicalization_id ${JSON.stringify(declared)}`);
    for (const [key, value] of Object.entries(capsule)) {
      if (key === "capsule_id" || key === "signature" || key === "key_id")
        continue;
      setMember(copy, key, value);
    }
    return sha256Hex(jcs(copy));
  }
  var MAX_PATH_FINDINGS = 64;
  var MAX_PATH_CHARS = 256;
  function byCodePoint(a, b) {
    const n = Math.min(a.length, b.length);
    for (let i = 0;i < n; i++) {
      const x = a.codePointAt(i);
      const y = b.codePointAt(i);
      if (x !== y)
        return x - y;
      if (x > 65535)
        i++;
    }
    return a.length - b.length;
  }
  function pathFind(value, predicate, limit, maxChars) {
    const out = [];
    const steps = [];
    const walk = (node) => {
      if (node instanceof JsonNumber) {
        if (out.length < limit && predicate(node))
          out.push(joinPath(steps, maxChars));
        return;
      }
      if (Array.isArray(node)) {
        for (let index = 0;index < node.length; index++) {
          steps.push(index);
          walk(node[index]);
          steps.pop();
        }
        return;
      }
      const record = object(node);
      if (record === undefined)
        return;
      for (const key of Object.keys(record).sort(byCodePoint)) {
        steps.push(key);
        walk(record[key]);
        steps.pop();
      }
    };
    walk(value);
    return out;
  }
  function joinPath(steps, maxChars) {
    let text = "";
    let room = maxChars;
    for (const step of steps) {
      const piece = typeof step === "number" ? `[${step}]` : text === "" ? step : `.${step}`;
      for (const ch of piece) {
        if (room === 0)
          return `${text}...`;
        text += ch;
        room--;
      }
    }
    return text === "" ? "<root>" : text;
  }
  var v4IrreversibilityClasses = registries.irreversibility_class;
  var STRING_MEMBERS = [
    ["disposition", "decision"],
    ["disposition", "verdict_class"],
    ["effect", "status"],
    ["effect", "type"],
    ["effect", "irreversibility_class"],
    ["effect", "effect_attestation"],
    ["effect", "external_ref"],
    ["chain", "relation"],
    ["cross_party", "correlator"],
    ["assurance", "effect_mode"],
    ["assurance", "attestation_mode"],
    ["assurance", "ledger_mode"],
    ["assurance", "cross_party_rung"],
    ["provenance_mode", "source_asserted_at"],
    ["provenance_mode", "import_batch"],
    ["provenance_mode", "imported_at"]
  ];
  var DEFERRAL_BINDING_PARENT_CLASSES = new Set([
    "deferred",
    "needs_decision",
    "hitl_dispatched",
    "escalated",
    "blocked",
    "expired"
  ]);
  var DEFERRAL_BINDING_CODES = new Set([
    "supersedes_action_mismatch",
    "supersedes_effect_type_mismatch",
    "supersedes_request_digest_mismatch"
  ]);
  function verdictClassOf(capsule) {
    return object(capsule.disposition)?.verdict_class;
  }
  async function storeCapsule(store, id) {
    for (const item of store) {
      const candidate = object(item);
      if (candidate?.capsule_id !== id || candidate.format_version !== "4" || candidate.canonicalization_id !== "jcs")
        continue;
      try {
        if (await computeCapsuleId(candidate) === id)
          return candidate;
      } catch {}
    }
    return;
  }
  async function effectAnchor(parent, store) {
    const seen = new Set;
    let anchor;
    let node = parent;
    for (;; ) {
      const vc = verdictClassOf(node);
      if (typeof vc !== "string" || !DEFERRAL_BINDING_PARENT_CLASSES.has(vc))
        break;
      const effect = object(node.effect);
      if (effect !== undefined)
        anchor = effect;
      const chain = object(node.chain);
      const up = chain?.parent_capsule_id;
      if (chain?.relation !== "supersedes" || typeof up !== "string" || seen.has(up))
        break;
      seen.add(up);
      const upper = await storeCapsule(store, up);
      if (upper === undefined)
        return { anchor, complete: false };
      node = upper;
    }
    return { anchor, complete: true };
  }
  async function deferralBindingFindings(capsule, parent, store) {
    const parentClass = verdictClassOf(parent);
    if (typeof parentClass !== "string" || !DEFERRAL_BINDING_PARENT_CLASSES.has(parentClass))
      return [];
    const findings = [];
    const parentAction = parent.action_id;
    if (typeof parentAction === "string" && capsule.action_id !== parentAction)
      findings.push({
        code: "supersedes_action_mismatch",
        detail: `supersedes over a ${parentClass} parent MUST carry the parent's action_id ${JSON.stringify(parentAction)} (§5.4.4 deferral binding rule)`,
        severity: "error",
        check: 6
      });
    const childEffect = object(capsule.effect);
    if (verdictClassOf(capsule) !== "executed" && childEffect === undefined)
      return findings;
    const { anchor, complete } = await effectAnchor(parent, store);
    if (!complete) {
      findings.push({
        code: "deferral_binding_not_evaluated",
        detail: "an earlier Capsule on the bound supersedes path is in the store only as an identifier or does not recompute; the effect binding was not evaluated (§5.4.4)",
        severity: "info",
        check: 6
      });
      return findings;
    }
    if (anchor === undefined)
      return findings;
    const anchorType = anchor.type;
    if (typeof anchorType === "string" && childEffect?.type !== anchorType)
      findings.push({
        code: "supersedes_effect_type_mismatch",
        detail: `effect.type MUST equal ${JSON.stringify(anchorType)}, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)`,
        severity: "error",
        check: 6
      });
    const anchorRequest = anchor.request_digest;
    if (typeof anchorRequest === "string" && childEffect?.request_digest !== anchorRequest)
      findings.push({
        code: "supersedes_request_digest_mismatch",
        detail: `effect.request_digest MUST equal ${anchorRequest}, the first Effect Record up the supersedes chain (§5.4.4 deferral binding rule)`,
        severity: "error",
        check: 6
      });
    return findings;
  }
  async function verifyClass1(capsule, store, extensions = {}) {
    const findings = [];
    const add = (code, detail, check, severity = "error") => {
      findings.push(check === undefined ? { code, detail, severity } : { code, detail, severity, check });
    };
    if (nestedTooDeep(capsule))
      return {
        ok: false,
        findings: [
          {
            code: "verifier_internal_error",
            detail: "Capsule is nested too deeply or contains itself",
            severity: "error"
          }
        ],
        assurance: {}
      };
    const top = object(capsule);
    if (top === undefined)
      return {
        ok: false,
        findings: [
          {
            code: "not_an_object",
            detail: "Capsule is not a JSON object",
            severity: "error",
            check: 1
          }
        ],
        assurance: {}
      };
    const references = referenceFindings(top, new Set([
      ...registries.citation_purpose,
      ...extensions.citation_purpose ?? []
    ]));
    for (const field of [
      "spec_version",
      "format_version",
      "capsule_id",
      "action_id",
      "action_type",
      "operator",
      "developer",
      "timestamp"
    ]) {
      if (!(field in top))
        add("missing_required_field", `${field} is REQUIRED (§5.1)`, 1);
      else if (typeof top[field] !== "string")
        add("field_not_string", `${field} MUST be a string (§5.1)`, 1);
    }
    const carriedId = typeof top.capsule_id === "string" && isHex64(top.capsule_id) ? top.capsule_id : undefined;
    if (typeof top.capsule_id === "string" && carriedId === undefined)
      add("capsule_id_malformed", "capsule_id MUST be 64 lowercase hex (§5.1)", 1);
    if (typeof top.action_type === "string" && top.action_type !== "fyi" && top.action_type !== "decide")
      add("action_type_invalid", "action_type MUST be 'fyi' or 'decide' (§5.1)", 1);
    if (typeof top.format_version === "string") {
      if (top.format_version === "4" && top.canonicalization_id !== "jcs")
        add(!("canonicalization_id" in top) ? "canonicalization_id_missing" : typeof top.canonicalization_id === "string" ? "canonicalization_profile_mismatch" : "canonicalization_id_not_string", 'format_version "4" REQUIRES canonicalization_id="jcs" (§5.1)', 1);
      else if (top.format_version !== "4")
        add("unsupported_format_version", `format_version ${JSON.stringify(top.format_version)} is not supported; expected "4" (§5.1)`, 1);
    }
    for (const field of [
      "effect",
      "assurance",
      "disposition",
      "chain",
      "cross_party",
      "self_reported_reasoning",
      "provenance_mode"
    ])
      if (field in top && object(top[field]) === undefined)
        add("block_not_object", `${field} MUST be a JSON object when present`, 1);
    for (const field of ["domain", "provenance"])
      if (field in top && typeof top[field] !== "string")
        add(`${field}_not_string`, `${field} MUST be a string when present (§-02)`, 1);
    if ("constraints" in top && !Array.isArray(top.constraints))
      add("constraints_not_array", "constraints MUST be an array when present (§8.1)", 1);
    for (const path of pathFind(top, (n) => /[.eE]/u.test(n.raw), MAX_PATH_FINDINGS, MAX_PATH_CHARS))
      add("float_in_digest_field", `floating-point value at ${path}; §5.1 forbids it`, 1);
    for (const path of pathFind(top, (n) => !/[.eE]/u.test(n.raw) && (BigInt(n.raw) > 9007199254740991n || BigInt(n.raw) < -9007199254740991n), MAX_PATH_FINDINGS, MAX_PATH_CHARS))
      add("unsafe_integer_in_digest_field", `integer outside the JS-safe range (+/-9007199254740991) at ${path}`, 1);
    const disposition = object(top.disposition);
    if (disposition !== undefined) {
      if (disposition.approver === undefined || disposition.approver === null)
        add("missing_required_field", "disposition.approver is REQUIRED (§5.4)", 1);
      else if (typeof disposition.approver !== "string")
        add("field_not_string", "disposition.approver MUST be a string (§5.4)", 1);
      else if (!["human", "policy", "counterparty"].includes(disposition.approver))
        add("approver_invalid", "disposition.approver has an invalid value (§5.4)", 1);
      if (!("decision" in disposition))
        add("missing_required_field", "disposition.decision is REQUIRED (§5.4)", 1);
      if (typeof disposition.human_disposed !== "boolean")
        add("field_not_bool", "disposition.human_disposed MUST be boolean (§5.4)", 1);
      if (disposition.human_disposed === true && disposition.approver !== "human")
        add("dishonest_human_disposed", "human_disposed=true with non-human approver (§5.4)", undefined, "warning");
    }
    if (Object.hasOwn(top, "epoch_id") && typeof top.epoch_id !== "string")
      add("field_not_string", "epoch_id MUST be a string when present (§5.1)", 1);
    for (const [block, member] of STRING_MEMBERS) {
      const members = object(top[block]);
      if (members !== undefined && Object.hasOwn(members, member) && typeof members[member] !== "string")
        add("field_not_string", `${block}.${member} MUST be a string when present (§6 check 1)`, 1);
    }
    findings.push(...references.filter((finding) => finding.check === 1));
    let recomputed;
    const identityProfileValid = top.format_version === "4" && top.canonicalization_id === "jcs";
    if (carriedId !== undefined && identityProfileValid) {
      try {
        recomputed = await computeCapsuleId(top);
        if (recomputed !== carriedId)
          add("capsule_id_mismatch", `recomputed ${recomputed} != carried ${carriedId}`, 2);
      } catch (error) {
        if (!(error instanceof JcsFloatError) && !(error instanceof JcsUnsafeIntegerError))
          add("capsule_id_uncomputable", String(error), 2);
      }
    }
    const effect = object(top.effect);
    const status = typeof effect?.status === "string" ? effect.status : "";
    if (status === "confirmed" && !(typeof effect?.response_digest === "string" && isHex64(effect.response_digest)))
      add("confirmed_without_response", "effect.status 'confirmed' requires 64-hex response_digest (§5.2)", 3);
    const effectMode = effect === undefined || status === "planned" ? "not_applicable" : status === "confirmed" && typeof effect.response_digest === "string" && isHex64(effect.response_digest) ? "confirmed" : "dispatched_unconfirmed";
    const verdict = typeof disposition?.verdict_class === "string" ? disposition.verdict_class : "";
    if (new Set([
      "blocked",
      "hitl_dispatched",
      "denied",
      "engine_failure",
      "deferred",
      "needs_decision",
      "expired",
      "escalated",
      "resolved"
    ]).has(verdict) && effectMode !== "not_applicable")
      add("verdict_effect_conflict", `verdict_class ${JSON.stringify(verdict)} requires effect_mode "not_applicable" (§5.4.2)`, 4);
    if (effectMode === "not_applicable" && effect?.effect_attestation !== undefined && effect.effect_attestation !== null)
      add("effect_attestation_present", "effect_attestation MUST be absent for effect_mode 'not_applicable' (§5.2)", 5);
    if (effect !== undefined && status !== "planned" && (effect.effect_attestation === undefined || effect.effect_attestation === null))
      add("effect_attestation_missing", "dispatched effect requires effect_attestation (§5.2)", 5);
    const chain = object(top.chain);
    if (chain !== undefined) {
      if (!(typeof chain.parent_capsule_id === "string" && isHex64(chain.parent_capsule_id)))
        add("chain_parent_malformed", "chain.parent_capsule_id MUST be 64-hex capsule_id (§5.4.4)", 6);
      if (!("relation" in chain))
        add("missing_required_field", "chain.relation is REQUIRED when chain block is present (§5.4.4)", 6);
      if (store === undefined)
        add("chain_check_store_level", "chain parent-existence and concurrent-supersedes are store-level checks (§6); not run without store", 6, "info");
      else {
        const ids = store instanceof Set ? store : new Set(store.map((item) => typeof item === "string" ? item : object(item)?.capsule_id).filter((id) => typeof id === "string"));
        if (typeof chain.parent_capsule_id === "string" && !ids.has(chain.parent_capsule_id))
          add("chain_parent_missing", `chain parent ${chain.parent_capsule_id} not found in store (§6)`, 6);
        else if (typeof chain.parent_capsule_id === "string" && chain.relation === "supersedes") {
          const parent = store instanceof Set ? undefined : await storeCapsule(store, chain.parent_capsule_id);
          if (parent === undefined)
            add("deferral_binding_not_evaluated", `chain parent ${chain.parent_capsule_id} is in the store only as an identifier or does not recompute; the deferral binding rule was not evaluated (§5.4.4)`, 6, "info");
          else
            findings.push(...await deferralBindingFindings(top, parent, store));
        }
      }
    }
    findings.push(...references.filter((finding) => finding.check === 6));
    const crossParty = object(top.cross_party);
    let crossPartyRung;
    if (crossParty !== undefined)
      crossPartyRung = typeof crossParty.counterparty_ref === "string" && isHex64(crossParty.counterparty_ref) && typeof crossParty.correlator === "string" && crossParty.correlator !== "" ? crossParty.substantive === true ? "full_bilateral" : "acknowledged_receipt" : "unilateral_fallback";
    const assurance = {
      effect_mode: effectMode,
      attestation_mode: "self_attested",
      ledger_mode: chain === undefined ? "standalone" : "chained",
      ...crossPartyRung === undefined ? {} : { cross_party_rung: crossPartyRung }
    };
    const stated = object(top.assurance);
    const rank = {
      not_applicable: 0,
      dispatched_unconfirmed: 0,
      confirmed: 1
    };
    if (typeof stated?.effect_mode === "string" && (rank[stated.effect_mode] ?? -1) > rank[effectMode])
      add("assurance_overclaim", `claimed effect_mode ${JSON.stringify(stated.effect_mode)} but verifier derived ${JSON.stringify(effectMode)} (§5.3)`, 7);
    const attestationRank = {
      self_attested: 0,
      anchored: 1
    };
    if (typeof stated?.attestation_mode === "string" && (attestationRank[stated.attestation_mode] ?? -1) > attestationRank.self_attested)
      add("assurance_overclaim", `claimed attestation_mode ${JSON.stringify(stated.attestation_mode)} but verifier derived "self_attested" (§5.3)`, 7, "info");
    const ledgerRank = {
      standalone: 0,
      chained: 1,
      anchored: 2
    };
    const ledgerMode = chain === undefined ? "standalone" : "chained";
    if (typeof stated?.ledger_mode === "string" && (ledgerRank[stated.ledger_mode] ?? -1) > ledgerRank[ledgerMode])
      add("assurance_overclaim", `claimed ledger_mode ${JSON.stringify(stated.ledger_mode)} but verifier derived ${JSON.stringify(ledgerMode)} (§5.3)`, 7, "info");
    const crossRank = {
      unilateral_fallback: 0,
      acknowledged_receipt: 1,
      full_bilateral: 2
    };
    if (typeof stated?.cross_party_rung === "string" && (crossRank[stated.cross_party_rung] ?? -1) > crossRank[crossPartyRung ?? "unilateral_fallback"])
      add("assurance_overclaim", `claimed cross_party_rung ${JSON.stringify(stated.cross_party_rung)} but verifier derived ${JSON.stringify(crossPartyRung ?? "unilateral_fallback")} (§5.3 Cross-party assurance)`, 7, "info");
    const fields = [
      ["verdict_class", disposition, "verdict_class"],
      ["disposition.decision", disposition, "decision"],
      ["effect.type", effect, "type"],
      ["irreversibility_class", effect, "irreversibility_class"],
      ["effect_attestation", effect, "effect_attestation"],
      ["chain.relation", chain, "relation"]
    ];
    for (const [registry, block, member] of fields) {
      const value = block?.[member];
      const accepted = new Set([
        ...registries[registry] ?? [],
        ...extensions[registry] ?? []
      ]);
      if (typeof value === "string" && !accepted.has(value)) {
        add("unknown_registry_value", `${member}=${JSON.stringify(value)} is not a seeded ${registry} value; informational, not rejected (§12)`, 8, "info");
        if (registry === "effect_attestation")
          add("effect_attestation_graded_floor", "unknown effect_attestation is graded no stronger than 'runtime_claimed' (§5.2)", 8, "info");
      }
    }
    findings.push(...references.filter((finding) => finding.check === 8));
    provenanceModeFindings(top, add, assurance);
    return {
      ok: !findings.some((finding) => finding.severity === "error"),
      findings,
      assurance,
      ...recomputed === undefined ? {} : { capsuleId: recomputed }
    };
  }
  var PROVENANCE_BACKFILLED_FIELDS = [
    "source_ref",
    "source_asserted_at",
    "import_batch",
    "imported_at"
  ];
  var nonEmptyString = (value) => typeof value === "string" && value !== "";
  var shown = (value) => value instanceof JsonNumber ? value.raw : JSON.stringify(value ?? null);
  function provenanceModeFindings(top, add, assurance) {
    const pm = object(top.provenance_mode);
    if (pm === undefined)
      return;
    const mode = pm.mode;
    if (mode === "backfilled" || mode === "contemporaneous")
      assurance.provenance_mode = mode;
    else
      add("provenance_mode_invalid", `provenance_mode.mode MUST be one of backfilled|contemporaneous (§5.3(bis) Provenance mode); got ${shown(mode)}`, 9);
    if (mode === "backfilled") {
      for (const field of PROVENANCE_BACKFILLED_FIELDS) {
        const value = pm[field];
        if (value === undefined || value === null || value === "")
          add("provenance_mode_missing_required_field", `provenance_mode.${field} is REQUIRED when mode='backfilled' (§5.3(bis) Provenance mode)`, 9);
      }
      if (Object.hasOwn(pm, "source_ref")) {
        const sourceRef = object(pm.source_ref);
        if (sourceRef === undefined)
          add("provenance_mode_source_ref_malformed", "provenance_mode.source_ref MUST be a JSON object when present (§5.3(bis) Provenance mode)", 9);
        else
          for (const field of ["type", "digest_alg", "digest"])
            if (!nonEmptyString(sourceRef[field]))
              add("provenance_mode_source_ref_malformed", `provenance_mode.source_ref.${field} MUST be a non-empty string (§5.3(bis) Provenance mode)`, 9);
      }
      if (typeof pm.imported_at === "string" && typeof pm.source_asserted_at === "string" && pm.imported_at === pm.source_asserted_at)
        add("provenance_time_laundering_shape", "provenance_mode.imported_at equals source_asserted_at on a backfilled record; this is the shape a laundering producer would construct to make an import look contemporaneous (§5.3(bis) Provenance mode)", 9);
      let timeRung;
      const rawRung = pm.time_rung;
      if (rawRung === "self_attested" || rawRung === "witnessed")
        timeRung = rawRung;
      else if (rawRung !== undefined && rawRung !== null)
        add("provenance_mode_invalid", `provenance_mode.time_rung MUST be one of self_attested|witnessed (§5.3(bis) Provenance mode); got ${shown(rawRung)}`, 9);
      const references = Array.isArray(top.references) ? top.references : [];
      const corroborated = references.some((raw) => {
        const reference = object(raw);
        return reference !== undefined && reference.citation_purpose === "corroborates_source_time" && nonEmptyString(reference.type) && nonEmptyString(reference.digest_alg) && nonEmptyString(reference.digest);
      });
      if (timeRung === "witnessed" && !corroborated)
        add("provenance_time_rung_overclaim", "provenance_mode.time_rung='witnessed' claimed without a well-formed references[] entry citing citation_purpose='corroborates_source_time' (§5.3(bis) Provenance mode)", 9);
      assurance.provenance_time_rung = corroborated ? "witnessed" : "self_attested";
    } else if (mode === "contemporaneous") {
      const orphaned = [...PROVENANCE_BACKFILLED_FIELDS, "time_rung"].filter((field) => pm[field] !== undefined && pm[field] !== null);
      if (orphaned.length)
        add("provenance_mode_invalid", `provenance_mode fields [${orphaned.join(" ")}] are meaningful only when mode='backfilled' (§5.3(bis) Provenance mode)`, 9);
    }
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/bundle.js
  init_browser();

  // node_modules/@action-state-group/agent-action-capsule/dist/cll-checkpoint.js
  init_browser();
  var object2 = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof JsonNumber);
  var integer = (value) => typeof value === "number" && Number.isSafeInteger(value);
  var hex2 = (value) => Uint8Array.from(value.match(/../gu), (byte) => Number.parseInt(byte, 16));
  var encodeBase64Url = (bytes) => btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join("")).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
  function base64UrlDecode(value) {
    const padded = `${value}${"=".repeat((4 - value.length % 4) % 4)}`;
    const binary = atob(padded.replaceAll("-", "+").replaceAll("_", "/"));
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    if (encodeBase64Url(bytes) !== value)
      throw new TypeError("non-canonical base64url");
    return bytes;
  }
  function decodeCose(encoded) {
    if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]*$/u.test(encoded))
      return;
    try {
      return base64UrlDecode(encoded);
    } catch {
      return;
    }
  }
  async function loadCheckpointMetadata() {
    try {
      const module = await Promise.resolve().then(() => (init_browser(), exports_browser));
      return typeof module.checkpointMetadata === "function" ? module.checkpointMetadata : undefined;
    } catch {
      return;
    }
  }
  async function signedCheckpointFields(cose, checkpointMetadata2) {
    const verify = checkpointMetadata2 ?? await loadCheckpointMetadata();
    if (verify === undefined)
      return;
    let metadata;
    try {
      metadata = await verify(cose);
    } catch {
      return;
    }
    return metadata === undefined ? undefined : {
      log_id: metadata.logId,
      mmr_size: Number(metadata.size),
      root: metadata.root,
      key_id: metadata.keyId,
      timestamp: metadata.timestamp,
      prev_size: Number(metadata.previousSize),
      prev_root: metadata.previousRoot
    };
  }
  function parseProof(raw) {
    if (!object2(raw) || raw.v !== 1 || raw.kind !== "inclusion" || !integer(raw.size) || !integer(raw.leaf_index) || raw.size < 0 || raw.leaf_index < 0)
      return;
    const hashes = (value) => Array.isArray(value) && value.every(isHex64) ? value : undefined;
    const witness = hashes(raw.witness), left = hashes(raw.peaks_left), right = hashes(raw.peaks_right);
    return witness && left && right ? {
      v: 1,
      kind: "inclusion",
      size: raw.size,
      leaf_index: raw.leaf_index,
      witness,
      peaks_left: left,
      peaks_right: right
    } : undefined;
  }
  async function verifyProof(root, identity, proof, leafIndex = proof.leaf_index) {
    const flattened = proof.witness.map(hex2);
    if (proof.peaks_right.length)
      flattened.push(await rootFromPeaks2(proof.peaks_right.map(hex2)));
    flattened.push(...proof.peaks_left.map(hex2).toReversed());
    return verifyHexInclusion2(root, BigInt(proof.size), BigInt(leafIndex), identity, flattened);
  }
  var uint = (value) => integer(value) && value >= 0;
  var hexList = (value) => Array.isArray(value) && value.every(isHex64);
  function consistencyProof2(raw) {
    if (!object2(raw) || raw.kind !== "consistency" || raw.v !== 1 || !uint(raw.old_size) || !uint(raw.new_size) || !hexList(raw.old_peaks) || !hexList(raw.new_peaks) || !Array.isArray(raw.witness) || !raw.witness.every(hexList))
      return;
    return {
      oldSize: BigInt(raw.old_size),
      newSize: BigInt(raw.new_size),
      oldPeaks: raw.old_peaks.map(hex2),
      witness: raw.witness.map((path2) => path2.map(hex2)),
      newPeaks: raw.new_peaks.map(hex2)
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/disclosure-path.js
  function resolveDisclosurePath(root, path2) {
    let value = root;
    for (const member of path2.split(".")) {
      if (member === "")
        return;
      value = asJsonObject(value)?.[member];
      if (value === undefined)
        return;
    }
    return value;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/disclosure-envelope.js
  var DISCLOSURE_MATCH = "disclosure_match";
  var DISCLOSURE_MISMATCH = "disclosure_mismatch";
  var DISCLOSURE_INELIGIBLE_FIELD = "disclosure_ineligible_field";
  var DISCLOSURE_NO_COMMITTED_DIGEST = "disclosure_no_committed_digest";
  async function verifyDisclosureEnvelope(envelope) {
    const wrapper = asJsonObject(envelope);
    const capsule = wrapper === undefined ? envelope : wrapper.capsule ?? null;
    const capsuleResult = await verifyClass1(capsule);
    const disclosures = asJsonObject(wrapper?.disclosures);
    const findings = [];
    const capsuleObject = asJsonObject(capsule);
    if (disclosures !== undefined) {
      for (const [member, value] of Object.entries(disclosures).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) {
        const path2 = Object.hasOwn(disclosureEligibleFields, member) ? disclosureEligibleFields[member] : undefined;
        if (path2 === undefined) {
          findings.push({ member, code: DISCLOSURE_INELIGIBLE_FIELD });
          continue;
        }
        const committed = capsuleObject === undefined ? undefined : resolveDisclosurePath(capsuleObject, path2);
        if (typeof committed !== "string" || !/^[0-9a-f]{64}$/u.test(committed)) {
          findings.push({ member, code: DISCLOSURE_NO_COMMITTED_DIGEST });
          continue;
        }
        let matches = false;
        try {
          const computed = await jsonDigest(value);
          matches = computed === committed;
        } catch {
          matches = false;
        }
        findings.push({
          member,
          code: matches ? DISCLOSURE_MATCH : DISCLOSURE_MISMATCH
        });
      }
    }
    const matched = findings.filter((finding) => finding.code === DISCLOSURE_MATCH).length;
    return {
      ok: capsuleResult.ok && findings.every((finding) => finding.code === DISCLOSURE_MATCH),
      capsuleResult,
      disclosuresChecked: findings.length,
      disclosuresMatched: matched,
      disclosureFindings: findings
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/ed25519-strict.js
  var SMALL_ORDER_Y = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"
  ];
  var ED25519_L = hexToBytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010");
  function strictPoint(encoded) {
    const y = Uint8Array.from(encoded);
    y[31] &= 127;
    const canonical = !(y[0] >= 237 && y.subarray(1, 31).every((b) => b === 255) && y[31] === 127);
    const hex3 = Array.from(y, (b) => b.toString(16).padStart(2, "0")).join("");
    return canonical && !SMALL_ORDER_Y.includes(hex3);
  }
  function strictEd25519(publicKey, signature) {
    if (publicKey.length !== 32 || signature.length !== 64)
      return false;
    if (!strictPoint(publicKey) || !strictPoint(signature.subarray(0, 32)))
      return false;
    for (let i = 31;i >= 0; i--) {
      const s = signature[32 + i];
      if (s !== ED25519_L[i])
        return s < ED25519_L[i];
    }
    return false;
  }
  async function verifyEd25519Strict(publicKey, signature, message) {
    if (!strictEd25519(publicKey, signature))
      return false;
    const subtle = globalThis.crypto.subtle;
    const key = await subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await subtle.verify({ name: "Ed25519" }, key, signature, message);
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/countersignature-stamp.js
  var COUNTERSIGN_RESULTS = [
    "established",
    "failed",
    "not present",
    "not checked",
    "inconclusive"
  ];
  var KEY_ID = /^[0-9a-f]{64}$/u;
  var RESULTS = new Set(COUNTERSIGN_RESULTS);
  function object3(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  }
  var PRODUCER_KEY_V1 = "producer-key/v1";
  function declaredProducerKeys(bundle) {
    const block = object3(object3(object3(bundle)?.extensions)?.[PRODUCER_KEY_V1]);
    const publicKey = block?.public_key;
    return typeof publicKey === "string" && KEY_ID.test(publicKey) ? [publicKey] : [];
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/bip340.js
  var P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
  var N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  var GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
  var GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
  var mod2 = (a, m) => (a % m + m) % m;
  function modPow(base, exponent, m) {
    let result = 1n;
    let b = mod2(base, m);
    for (let e = exponent;e > 0n; e >>= 1n) {
      if (e & 1n)
        result = result * b % m;
      b = b * b % m;
    }
    return result;
  }
  function invert2(a, m) {
    let [r0, r1] = [mod2(a, m), m];
    let [s0, s1] = [1n, 0n];
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
    }
    return mod2(s0, m);
  }
  function add2(a, b) {
    if (a === null)
      return b;
    if (b === null)
      return a;
    const [x1, y1] = a;
    const [x2, y2] = b;
    let lambda;
    if (x1 === x2) {
      if (mod2(y1 + y2, P) === 0n)
        return null;
      lambda = mod2(3n * x1 * x1 * invert2(2n * y1, P), P);
    } else
      lambda = mod2((y2 - y1) * invert2(x2 - x1, P), P);
    const x3 = mod2(lambda * lambda - x1 - x2, P);
    return [x3, mod2(lambda * (x1 - x3) - y1, P)];
  }
  function multiply(point, scalar) {
    let result = null;
    let addend = point;
    for (let k = scalar;k > 0n; k >>= 1n) {
      if (k & 1n)
        result = add2(result, addend);
      addend = add2(addend, addend);
    }
    return result;
  }
  var bytesToInt = (bytes) => bytes.reduce((n, byte) => n << 8n | BigInt(byte), 0n);
  function hexBytes(hex3) {
    if (!/^(?:[0-9a-f]{2})*$/iu.test(hex3))
      return;
    const out = new Uint8Array(hex3.length / 2);
    for (let i = 0;i < out.length; i++)
      out[i] = parseInt(hex3.slice(2 * i, 2 * i + 2), 16);
    return out;
  }
  var encoder3 = new TextEncoder;
  function taggedHash(tag, ...parts) {
    const tagHash = sha256(encoder3.encode(tag));
    const data = new Uint8Array(64 + parts.reduce((total, part) => total + part.length, 0));
    data.set(tagHash, 0);
    data.set(tagHash, 32);
    let offset = 64;
    for (const part of parts) {
      data.set(part, offset);
      offset += part.length;
    }
    return sha256(data);
  }
  function verifyBip340(keyHex, message, signatureHex) {
    const key = hexBytes(keyHex);
    const signature = hexBytes(signatureHex);
    if (key === undefined || signature === undefined || key.length !== 32 || signature.length !== 64 || message.length !== 32)
      return false;
    const x = bytesToInt(key);
    if (x >= P)
      return false;
    const ySquared = mod2(x * x * x + 7n, P);
    let y = modPow(ySquared, (P + 1n) / 4n, P);
    if (mod2(y * y, P) !== ySquared)
      return false;
    if (y & 1n)
      y = P - y;
    const r = bytesToInt(signature.subarray(0, 32));
    const s = bytesToInt(signature.subarray(32));
    if (r >= P || s >= N)
      return false;
    const e = mod2(bytesToInt(taggedHash("BIP0340/challenge", signature.subarray(0, 32), key, message)), N);
    const sG = multiply([GX, GY], s);
    const eP = multiply([x, y], e);
    const result = add2(sG, eP === null ? null : [eP[0], mod2(-eP[1], P)]);
    return result !== null && (result[1] & 1n) === 0n && result[0] === r;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/controller-binding.js
  var BINDING_VERSION = "controller-binding/0";
  var REVOCATION_VERSION = "controller-binding-revocation/0";
  var REVOCATION_METHOD = "revocation_statement/0";
  var CLAIM_SAME_CONTROLLER = "same_controller_asserted";
  var CLAIM_DELEGATED_BY = "delegated_by";
  var CLAIM_SAME_ORGANIZATION = "same_organization_credentialed";
  var METHOD_DUAL_SIGNATURE = "dual_signature/0";
  var METHOD_DUAL_SIGNATURE_CREDENTIAL = "dual_signature_credential/0";
  var KEY_ED25519 = "ed25519";
  var KEY_BIP340 = "bip340";
  var NOSTR_KIND = 3374;
  var MAX_CREATED_AT = 2n ** 53n - 1n;
  var PROPERTY_FORM = "controller_binding_form";
  var PROPERTY_SIGNATURES = "controller_binding_signatures";
  var PROPERTY_WINDOW = "controller_binding_window";
  var PROPERTY_REVOCATION = "controller_binding_revocation";
  var PROPERTY_CREDENTIAL = "controller_binding_credential";
  var STATUS_PASS = "PASS";
  var STATUS_FAIL = "FAIL";
  var STATUS_NOT_PRESENT = "NOT_PRESENT";
  var STATUS_NOT_CHECKED = "NOT_CHECKED";
  var STATUS_INCONCLUSIVE = "INCONCLUSIVE";
  var PROVES_CONTROL = "control of both keys at the ceremony";
  var PROVES_CREDENTIALED = "a trusted issuer key states that both keys are held within one organization";
  var CLAIMS = {
    [CLAIM_SAME_CONTROLLER]: {
      method: METHOD_DUAL_SIGNATURE,
      added: "",
      states: "both key holders state that one controller holds both keys"
    },
    [CLAIM_DELEGATED_BY]: {
      method: METHOD_DUAL_SIGNATURE,
      added: "delegator",
      states: "both key holders state that the delegator delegated to the other key"
    },
    [CLAIM_SAME_ORGANIZATION]: {
      method: METHOD_DUAL_SIGNATURE_CREDENTIAL,
      added: "credential",
      states: "both key holders state that both keys are held within one organization"
    }
  };
  var COMMON = [
    "binding_version",
    "claim",
    "method",
    "keys",
    "issued_at",
    "not_before",
    "not_after",
    "revocation",
    "nonce",
    "sigs"
  ];
  var HEX128 = /^[0-9a-f]{128}$/u;
  var HEX64 = /^[0-9a-f]{64}$/u;
  var NONCE32 = /^[0-9a-f]{32,}$/u;
  var PROFILE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/u;
  var RECORD_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?Z$/u;
  var NS = 1000000000n;
  function daysFromCivil(y, m, d) {
    const year = m <= 2 ? y - 1 : y;
    const era = Math.floor(year / 400);
    const yoe = year - era * 400;
    const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
    const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
    return era * 146097 + doe - 719468;
  }
  function daysInMonth(y, m) {
    if (m === 2)
      return y % 4 === 0 && y % 100 !== 0 || y % 400 === 0 ? 29 : 28;
    return [4, 6, 9, 11].includes(m) ? 30 : 31;
  }
  function parseTime(text, form) {
    if (typeof text !== "string")
      return;
    const match = form.exec(text);
    if (match === null)
      return;
    const [y, mo, d, h, mi, s] = match.slice(1, 7).map(Number);
    if (mo < 1 || mo > 12 || d < 1 || d > daysInMonth(y, mo) || h > 23 || mi > 59 || s > 59)
      return;
    const seconds = BigInt(daysFromCivil(y, mo, d)) * 86400n + BigInt(h * 3600 + mi * 60 + s);
    const fraction = (match[7] ?? "").slice(0, 9).padEnd(9, "0");
    return seconds * NS + BigInt(fraction);
  }
  var parseProfileTime = (text) => parseTime(text, PROFILE_TIME);
  var parseRecordTime = (text) => parseTime(text, RECORD_TIME);
  var isObject = (value) => asJsonObject(value) !== undefined;
  var isKey = (value) => typeof value === "string" && HEX64.test(value);
  function hasMembers(value, names) {
    const own = Object.keys(value);
    return own.length === names.length && names.every((n) => Object.hasOwn(value, n));
  }
  function without(value, name) {
    const out = {};
    for (const [k, v] of Object.entries(value))
      if (k !== name)
        Object.defineProperty(out, k, {
          value: v,
          writable: true,
          enumerable: true,
          configurable: true
        });
    return out;
  }
  var hex3 = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  function hexToBytes4(text) {
    const out = new Uint8Array(text.length / 2);
    for (let i = 0;i < out.length; i++)
      out[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
    return out;
  }
  var encoder4 = new TextEncoder;
  var toBytes = (value) => typeof value === "string" ? encoder4.encode(value) : value;
  var DECLARATION_MEMBERS = [
    "profile",
    "asserted_by",
    "binding",
    "list_digest",
    "as_of",
    "max_age"
  ];
  function parseDeclaration(octets) {
    const d = {
      profile: "",
      assertedBy: "",
      binding: "",
      listDigest: "",
      asOf: "",
      maxAge: 0n
    };
    let value;
    try {
      value = decodeStrictJson(octets);
    } catch (error) {
      return {
        declaration: d,
        error: `the declaration is not one JSON value: ${String(error)}`
      };
    }
    if (!isObject(value))
      return { declaration: d, error: "the declaration is not a JSON object" };
    if (typeof value.profile === "string")
      d.profile = value.profile;
    if (typeof value.asserted_by === "string")
      d.assertedBy = value.asserted_by;
    if (typeof value.as_of === "string")
      d.asOf = value.as_of;
    if (!hasMembers(value, DECLARATION_MEMBERS))
      return {
        declaration: d,
        error: "the declaration does not have exactly profile, asserted_by, binding, " + "list_digest, as_of and max_age"
      };
    if (typeof value.profile !== "string")
      return { declaration: d, error: "profile is not a text string" };
    if (typeof value.asserted_by !== "string")
      return { declaration: d, error: "asserted_by is not a text string" };
    const binding = typeof value.binding === "string" ? value.binding : "";
    const listDigest = typeof value.list_digest === "string" ? value.list_digest : "";
    const out = { ...d, binding, listDigest };
    if (!HEX64.test(binding) || !HEX64.test(listDigest))
      return {
        declaration: out,
        error: "binding or list_digest is not 64 lowercase hex characters"
      };
    if (parseProfileTime(value.as_of) === undefined)
      return { declaration: out, error: "as_of is not a time" };
    const number = value.max_age;
    if (!(number instanceof JsonNumber) || !/^-?[0-9]+$/u.test(number.raw))
      return { declaration: out, error: "max_age is not an integer" };
    const maxAge = BigInt(number.raw);
    if (maxAge < 0n || maxAge > MAX_CREATED_AT)
      return {
        declaration: out,
        error: "max_age is not an integer from 0 to 2^53 - 1"
      };
    return { declaration: { ...out, maxAge } };
  }
  function wellFormed(r) {
    const claim = r.claim;
    if (typeof claim !== "string" || !Object.hasOwn(CLAIMS, claim))
      return false;
    const spec = CLAIMS[claim];
    const names = [...COMMON];
    if (spec.added !== "")
      names.push(spec.added);
    if (Object.hasOwn(r, "key_types"))
      names.push("key_types");
    if (!hasMembers(r, names) || r.binding_version !== BINDING_VERSION)
      return false;
    const method = r.method;
    if (typeof method !== "string")
      return false;
    for (const other of Object.values(CLAIMS))
      if (other.method === method && method !== spec.method)
        return false;
    const keys = r.keys;
    if (!Array.isArray(keys) || keys.length !== 2 || !isKey(keys[0]) || !isKey(keys[1]) || keys[0] >= keys[1])
      return false;
    const issued = parseProfileTime(r.issued_at);
    const notBefore = parseProfileTime(r.not_before);
    const notAfter = parseProfileTime(r.not_after);
    if (issued === undefined || notBefore === undefined || notAfter === undefined || notBefore > issued || !(issued < notAfter))
      return false;
    if (r.revocation !== REVOCATION_METHOD)
      return false;
    const nonce = r.nonce;
    if (typeof nonce !== "string")
      return false;
    if (Object.hasOwn(r, "key_types")) {
      const list = r.key_types;
      if (!Array.isArray(list) || list.length !== 2 || typeof list[0] !== "string" || typeof list[1] !== "string")
        return false;
      if (list.includes(KEY_BIP340) && !NONCE32.test(nonce))
        return false;
    }
    if (!Array.isArray(r.sigs))
      return false;
    for (const entry of r.sigs)
      if (!isObject(entry) || !hasMembers(entry, ["key_id", "sig"]))
        return false;
    if (spec.added === "delegator")
      return r.delegator === keys[0] || r.delegator === keys[1];
    if (spec.added === "credential") {
      const c = r.credential;
      return isObject(c) && hasMembers(c, ["issuer", "method", "digest"]) && isKey(c.issuer) && typeof c.method === "string" && isKey(c.digest);
    }
    return true;
  }
  function keyTypes(r) {
    const list = r.key_types;
    if (!Array.isArray(list))
      return [KEY_ED25519, KEY_ED25519];
    return [list[0], list[1]];
  }
  async function verifyHex(key, sig, message) {
    if (typeof sig !== "string" || !HEX128.test(sig) || !HEX64.test(key))
      return false;
    return verifyEd25519Strict(hexToBytes4(key), hexToBytes4(sig), message);
  }
  function verifyNostr(key, sig, version, signed) {
    if (!isObject(sig) || !hasMembers(sig, ["created_at", "sig"]))
      return false;
    const text = sig.sig;
    if (typeof text !== "string" || !HEX128.test(text))
      return false;
    const number = sig.created_at;
    if (!(number instanceof JsonNumber) || !/^-?[0-9]+$/u.test(number.raw))
      return false;
    const createdAt = BigInt(number.raw);
    if (createdAt < 0n || createdAt > MAX_CREATED_AT)
      return false;
    if (!HEX64.test(key))
      return false;
    const event = `[0,"${key}",${createdAt},${NOSTR_KIND},[],"${version}:${hex3(sha256(signed))}"]`;
    return verifyBip340(key, sha256(encoder4.encode(event)), text);
  }
  async function verifySig(key, keyType, sig, version, signed) {
    if (keyType === KEY_ED25519)
      return verifyHex(key, sig, signed);
    if (keyType === KEY_BIP340)
      return verifyNostr(key, sig, version, signed);
    return false;
  }
  async function signatures(r, keys, types) {
    if (r.method !== CLAIMS[r.claim].method)
      return STATUS_NOT_CHECKED;
    for (const t of types)
      if (t !== KEY_ED25519 && t !== KEY_BIP340)
        return STATUS_NOT_CHECKED;
    let input;
    try {
      input = jcs(without(r, "sigs"));
    } catch {
      return STATUS_FAIL;
    }
    const sigs = r.sigs;
    if (sigs.length !== 2)
      return STATUS_FAIL;
    for (let i = 0;i < 2; i++) {
      const entry = sigs[i];
      if (entry.key_id !== keys[i] || !await verifySig(keys[i], types[i], entry.sig, BINDING_VERSION, input))
        return STATUS_FAIL;
    }
    return STATUS_PASS;
  }
  async function revocation(digest, keys, types, ts, statements) {
    for (const octets of statements) {
      let s;
      try {
        s = decodeStrictJson(octets);
      } catch {
        continue;
      }
      if (!isObject(s) || !hasMembers(s, [
        "revocation_version",
        "binding",
        "key_id",
        "revoked_at",
        "sig"
      ]) || s.revocation_version !== REVOCATION_VERSION || s.binding !== digest || s.key_id !== keys[0] && s.key_id !== keys[1])
        continue;
      const keyType = s.key_id === keys[1] ? types[1] : types[0];
      let signed;
      try {
        signed = jcs(without(s, "sig"));
      } catch {
        continue;
      }
      if (!await verifySig(s.key_id, keyType, s.sig, REVOCATION_VERSION, signed))
        continue;
      const revokedAt = parseProfileTime(s.revoked_at);
      if (revokedAt === undefined)
        continue;
      for (const t of ts)
        if (revokedAt <= t)
          return STATUS_FAIL;
    }
    return STATUS_NOT_CHECKED;
  }
  function listEntries(list) {
    let value;
    try {
      value = decodeStrictJson(list);
    } catch {
      return;
    }
    if (!Array.isArray(value))
      return;
    const entries = [];
    for (const item of value)
      try {
        entries.push(jcs(item));
      } catch {}
    return entries;
  }
  var floorSeconds = (t) => t >= 0n ? t / NS : -((-t + NS - 1n) / NS);
  function whyNot(declared, received, l, digest, ts) {
    if (declared.error !== undefined)
      return declared.error;
    const d = declared.declaration;
    if (d.binding !== digest)
      return "the declaration names another binding";
    if (d.listDigest !== received)
      return "list_digest is not the digest of the list received";
    if (listEntries(l.list) === undefined)
      return "the list is not a JSON array";
    if (ts.length === 0)
      return "no time T was asked about";
    const asOf = parseProfileTime(d.asOf);
    for (const t of ts)
      if (asOf < t)
        return "as_of is earlier than a time asked about";
    if (asOf > l.evaluatedAt)
      return "as_of is later than the evaluation time";
    if (floorSeconds(l.evaluatedAt) - floorSeconds(asOf) > d.maxAge)
      return "the evaluation time is more than max_age after as_of";
    return "";
  }
  function listReport(l, digest, ts) {
    const received = hex3(sha256(toBytes(l.list)));
    const declared = parseDeclaration(l.declaration);
    const d = declared.declaration;
    const reason = whyNot(declared, received, l, digest, ts);
    return {
      profile: d.profile,
      assertedBy: d.assertedBy,
      listDigest: received,
      asOf: d.asOf,
      counts: reason === "",
      ...reason === "" ? {} : { reason }
    };
  }
  async function credentialStatus(c, keys, opts) {
    if (opts.credential === undefined)
      return STATUS_NOT_PRESENT;
    const verify = opts.credentialVerifiers?.[c.method];
    if (verify === undefined || !Object.hasOwn(opts.credentialVerifiers, c.method))
      return STATUS_NOT_CHECKED;
    const octets = toBytes(opts.credential);
    if (hex3(sha256(octets)) !== c.digest)
      return STATUS_FAIL;
    const status = await verify(octets, c, keys);
    return status === STATUS_PASS || status === STATUS_FAIL || status === STATUS_INCONCLUSIVE ? status : STATUS_FAIL;
  }
  async function verifyBinding(record, ts, opts = {}) {
    const properties = {};
    const proves = [];
    let value;
    try {
      value = decodeStrictJson(record);
    } catch {
      properties[PROPERTY_FORM] = STATUS_FAIL;
      return { properties, proves };
    }
    if (!isObject(value)) {
      properties[PROPERTY_FORM] = STATUS_FAIL;
      return { properties, proves };
    }
    const r = value;
    let bindingDigest;
    try {
      bindingDigest = hex3(sha256(jcs(without(r, "sigs"))));
    } catch {}
    const claim = typeof r.claim === "string" ? r.claim : undefined;
    let named;
    if (Array.isArray(r.keys) && r.keys.length === 2 && typeof r.keys[0] === "string" && typeof r.keys[1] === "string")
      named = [r.keys[0], r.keys[1]];
    const head2 = {
      ...claim === undefined ? {} : { claim },
      ...named === undefined ? {} : { keys: named },
      ...bindingDigest === undefined ? {} : { bindingDigest }
    };
    if (!wellFormed(r)) {
      properties[PROPERTY_FORM] = STATUS_FAIL;
      return { ...head2, properties, proves };
    }
    properties[PROPERTY_FORM] = STATUS_PASS;
    const keys = named;
    const delegator = typeof r.delegator === "string" ? r.delegator : undefined;
    const notBeforeText = r.not_before;
    const notAfterText = r.not_after;
    const types = keyTypes(r);
    properties[PROPERTY_SIGNATURES] = await signatures(r, keys, types);
    properties[PROPERTY_WINDOW] = ts.length === 0 ? STATUS_NOT_CHECKED : STATUS_PASS;
    const notBefore = parseProfileTime(notBeforeText);
    const notAfter = parseProfileTime(notAfterText);
    for (const t of ts)
      if (t < notBefore || !(t < notAfter))
        properties[PROPERTY_WINDOW] = STATUS_FAIL;
    let statements = (opts.revocations ?? []).map(toBytes);
    if (opts.revocationList !== undefined)
      statements = [
        ...statements,
        ...listEntries(opts.revocationList.list) ?? []
      ];
    properties[PROPERTY_REVOCATION] = await revocation(bindingDigest ?? "", keys, types, ts, statements);
    let list;
    if (opts.revocationList !== undefined) {
      list = listReport(opts.revocationList, bindingDigest ?? "", ts);
      if (list.counts && properties[PROPERTY_REVOCATION] !== STATUS_FAIL)
        properties[PROPERTY_REVOCATION] = STATUS_PASS;
    }
    if (claim === CLAIM_SAME_ORGANIZATION) {
      const c = r.credential;
      properties[PROPERTY_CREDENTIAL] = await credentialStatus({
        issuer: c.issuer,
        method: c.method,
        digest: c.digest
      }, keys, opts);
    }
    if (properties[PROPERTY_SIGNATURES] === STATUS_PASS) {
      proves.push(PROVES_CONTROL, CLAIMS[claim].states);
      if (properties[PROPERTY_CREDENTIAL] === STATUS_PASS)
        proves.push(PROVES_CREDENTIALED);
    }
    return {
      ...head2,
      ...delegator === undefined ? {} : { delegator },
      notBefore: notBeforeText,
      notAfter: notAfterText,
      properties,
      proves,
      ...list === undefined ? {} : { revocationList: list }
    };
  }
  function bindingApplies(report) {
    const p = report.properties;
    return p[PROPERTY_FORM] === STATUS_PASS && p[PROPERTY_SIGNATURES] === STATUS_PASS && p[PROPERTY_WINDOW] === STATUS_PASS && p[PROPERTY_REVOCATION] !== STATUS_FAIL;
  }
  function bindingBindsPair(report, a, b) {
    const keys = report.keys;
    return keys !== undefined && (keys[0] === a && keys[1] === b || keys[0] === b && keys[1] === a);
  }
  var bindingAppliesTo = (report, a, b) => bindingBindsPair(report, a, b) && bindingApplies(report);

  // node_modules/@action-state-group/agent-action-capsule/dist/cose-receipt.js
  var COSE_SIGN1_TAG = 18n;
  var HDR_ALG = 1n;
  var HDR_CRIT = 2n;
  var HDR_CWT_CLAIMS = 15n;
  var HDR_VDS = 395n;
  var HDR_VDP = 396n;
  var VDP_INCLUSION_PROOFS = -1n;
  var VDS_RFC9162_SHA256 = 1n;
  var ALG_EDDSA = -8n;
  var ALG_ES256 = -7n;
  var HDR_GRADE = -65537n;
  var UNDERSTOOD = new Set([HDR_ALG, HDR_CRIT, HDR_VDS, HDR_CWT_CLAIMS]);
  var MAX_MESSAGE_BYTES = 10 * 1024 * 1024;
  var MAX_INCLUSION_PROOFS = 16;
  var MAX_AUDIT_PATH = 64;
  var MAX_TREE_SIZE = 1n << 62n;
  var MAX_RECEIPT_DEPTH = 16;

  class CborMap {
    entries;
    constructor(entries) {
      this.entries = entries;
    }
    has(key) {
      return this.entries.some(([k]) => k === key);
    }
    get(key) {
      return this.entries.find(([k]) => k === key)?.[1];
    }
  }

  class CborTag {
    tag;
    value;
    constructor(tag, value) {
      this.tag = tag;
      this.value = value;
    }
  }

  class CborSimple {
    value;
    constructor(value) {
      this.value = value;
    }
  }
  var utf82 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  function decodeReceiptItem(data, topTag, shortest = true) {
    const value = decodeCbor(data, shortest);
    const walk = (item, depth) => {
      if (typeof item === "bigint" && item < -(1n << 63n))
        throw new SyntaxError("an integer below -2^63");
      if (item instanceof CborTag) {
        if (!(depth === 0 && topTag && item.tag === COSE_SIGN1_TAG))
          throw new SyntaxError("a tag other than the outer tag 18");
        walk(item.value, depth + 1);
      } else if (Array.isArray(item)) {
        for (const inner of item)
          walk(inner, depth + 1);
      } else if (item instanceof CborMap) {
        for (const [key, inner] of item.entries) {
          if (typeof key !== "bigint" && typeof key !== "string")
            throw new SyntaxError("a map key that is not an integer or text");
          walk(key, depth + 1);
          walk(inner, depth + 1);
        }
      } else if (!(item === null || typeof item === "boolean" || typeof item === "bigint" || typeof item === "string" || item instanceof Uint8Array))
        throw new SyntaxError("a float or a simple value");
    };
    walk(value, 0);
    return value;
  }
  function decodeWellFormedItem(data, topTag) {
    return decodeReceiptItem(data, topTag, false);
  }
  function decodeCbor(data, shortest = true) {
    let offset = 0;
    const byte = () => {
      const value2 = data[offset++];
      if (value2 === undefined)
        throw new SyntaxError("truncated CBOR");
      return value2;
    };
    const take = (length) => {
      if (BigInt(offset) + length > BigInt(data.length))
        throw new SyntaxError("truncated CBOR");
      const value2 = data.slice(offset, offset + Number(length));
      offset += Number(length);
      return value2;
    };
    const argument = (add3) => {
      if (add3 < 24)
        return BigInt(add3);
      const width = [1, 2, 4, 8][add3 - 24];
      if (width === undefined)
        throw new SyntaxError("indefinite or reserved CBOR length");
      let value2 = 0n;
      for (let i = 0;i < width; i += 1)
        value2 = value2 << 8n | BigInt(byte());
      if (shortest && value2 < [24n, 1n << 8n, 1n << 16n, 1n << 32n][add3 - 24])
        throw new SyntaxError("CBOR argument is not in its shortest form");
      return value2;
    };
    const item = (depth) => {
      if (depth > MAX_RECEIPT_DEPTH)
        throw new SyntaxError("CBOR nesting too deep");
      const first = byte(), major = first >>> 5, add3 = first & 31;
      if (major === 7) {
        if (add3 === 20)
          return false;
        if (add3 === 21)
          return true;
        if (add3 === 22)
          return null;
        if (add3 === 23)
          return;
        if (add3 < 20)
          return new CborSimple(add3);
        if (add3 === 24) {
          const value3 = byte();
          if (value3 < 32)
            throw new SyntaxError("non-preferred simple value");
          return new CborSimple(value3);
        }
        if (add3 >= 28)
          throw new SyntaxError("reserved or break CBOR value");
        const raw = take(add3 === 25 ? 2n : add3 === 26 ? 4n : 8n);
        const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
        if (add3 === 25)
          return halfFloat(view.getUint16(0));
        const value2 = add3 === 26 ? view.getFloat32(0) : view.getFloat64(0);
        if (Number.isNaN(value2) || fitsHalf(value2) || add3 === 27 && Math.fround(value2) === value2)
          throw new SyntaxError("CBOR float is not in its shortest form");
        return value2;
      }
      const length = argument(add3);
      if (major === 0)
        return length;
      if (major === 1)
        return -1n - length;
      if (major === 2)
        return take(length);
      if (major === 3)
        return utf82.decode(take(length));
      if (major === 6)
        return new CborTag(length, item(depth + 1));
      if (length > BigInt(data.length - offset))
        throw new SyntaxError("truncated CBOR");
      if (major === 4) {
        const out = [];
        for (let i = 0n;i < length; i += 1n)
          out.push(item(depth + 1));
        return out;
      }
      const entries = [], keys = new Set;
      for (let i = 0n;i < length; i += 1n) {
        const key = item(depth + 1), identity = identityOf(key);
        if (keys.has(identity))
          throw new SyntaxError("duplicate CBOR map key");
        keys.add(identity);
        entries.push([key, item(depth + 1)]);
      }
      return new CborMap(entries);
    };
    const value = item(0);
    if (offset !== data.length)
      throw new SyntaxError("trailing CBOR bytes");
    return value;
  }
  function halfFloat(bits) {
    const exponent = bits >>> 10 & 31, fraction = bits & 1023, sign = bits & 32768 ? -1 : 1;
    if (exponent === 0)
      return sign * fraction * 2 ** -24;
    if (exponent === 31)
      return fraction ? Number.NaN : sign * Infinity;
    return sign * (1 + fraction / 1024) * 2 ** (exponent - 15);
  }
  function fitsHalf(value) {
    const magnitude = Math.abs(value);
    if (magnitude === 0 || magnitude === Infinity)
      return true;
    if (magnitude > 65504)
      return false;
    const exponent = Math.floor(Math.log2(magnitude));
    return Number.isInteger(magnitude * 2 ** (exponent >= -14 ? 10 - exponent : 24));
  }
  function identityOf(value) {
    if (typeof value === "bigint")
      return `i${value}`;
    if (typeof value === "number")
      return `f${value}`;
    if (typeof value === "string")
      return `t${JSON.stringify(value)}`;
    if (value instanceof Uint8Array)
      return `b${value.join()}`;
    if (Array.isArray(value))
      return `a[${value.map(identityOf).join(",")}]`;
    if (value instanceof CborMap)
      return `m{${value.entries.map(([k, v]) => `${identityOf(k)}:${identityOf(v)}`).sort().join(",")}}`;
    if (value instanceof CborTag)
      return `g${value.tag}(${identityOf(value.value)})`;
    if (value instanceof CborSimple)
      return `s${value.value}`;
    return `s${String(value)}`;
  }
  var sha2563 = async (bytes) => hexToBytes(await sha256Hex(bytes));
  function largestPowerOfTwoBelow(n) {
    let k = 1n;
    while (k * 2n < n)
      k *= 2n;
    return k;
  }
  function expectedPathLength(size, index) {
    let count = 0;
    while (size > 1n) {
      const k = largestPowerOfTwoBelow(size);
      if (index < k)
        size = k;
      else
        [size, index] = [size - k, index - k];
      count += 1;
    }
    return count;
  }
  async function rootFromInclusion(entry, index, size, path2) {
    const siblings = [...path2];
    const fold = async (n, m) => {
      if (n === 1n)
        return sha2563(concat(Uint8Array.of(0), entry));
      const k = largestPowerOfTwoBelow(n);
      const sibling = siblings.pop();
      return m < k ? sha2563(concat(Uint8Array.of(1), await fold(k, m), sibling)) : sha2563(concat(Uint8Array.of(1), sibling, await fold(n - k, m - k)));
    };
    return fold(size, index);
  }
  function inclusionProof2(blob) {
    const value = decodeReceiptItem(blob, false);
    if (!Array.isArray(value) || value.length !== 3)
      throw new SyntaxError("inclusion proof must be [tree_size, leaf_index, [path]]");
    const [size, index, path2] = value;
    if (typeof size !== "bigint" || typeof index !== "bigint")
      throw new SyntaxError("inclusion proof sizes must be integers");
    if (!Array.isArray(path2) || path2.length > MAX_AUDIT_PATH)
      throw new SyntaxError("inclusion proof path must be a short array");
    const nodes = path2;
    if (!nodes.every((node) => node instanceof Uint8Array && node.length === 32))
      throw new SyntaxError("inclusion proof path nodes must be 32 bytes");
    if (index < 0n || index >= size || size > MAX_TREE_SIZE)
      throw new SyntaxError("invalid tree size or leaf index");
    if (nodes.length !== expectedPathLength(size, index))
      throw new SyntaxError("invalid inclusion proof path length");
    return { size, index, path: nodes };
  }
  var P256_ALGORITHM = hexToBytes("301306072a8648ce3d020106082a8648ce3d030107");
  var ED25519_ALGORITHM = hexToBytes("300506032b6570");
  function spkiKeyType(spki) {
    if (spki[0] !== 48 || spki[1] === undefined)
      return "other";
    const lengthBytes = spki[1] & 128 ? spki[1] & 127 : 0;
    if (lengthBytes > 2)
      return "other";
    let length = lengthBytes ? 0 : spki[1];
    for (let i = 0;i < lengthBytes; i += 1)
      length = length * 256 + (spki[2 + i] ?? 0);
    const start = 2 + lengthBytes;
    if (start + length !== spki.length)
      return "other";
    const algorithmLength = spki[start + 1];
    if (spki[start] !== 48 || algorithmLength === undefined || algorithmLength & 128)
      return "other";
    const algorithm = spki.subarray(start, start + 2 + algorithmLength);
    const same2 = (expected) => algorithm.length === expected.length && algorithm.every((byte, i) => byte === expected[i]);
    return same2(P256_ALGORITHM) ? "p256" : same2(ED25519_ALGORITHM) ? "ed25519" : "other";
  }
  async function verifyCoseReceipt(receipt, leaf, publicKeySpki) {
    const fail = (reason) => ({
      ok: false,
      reason
    });
    try {
      if (receipt.length > MAX_MESSAGE_BYTES)
        return fail("receipt too large");
      const outer = decodeReceiptItem(receipt, true);
      if (!(outer instanceof CborTag) || outer.tag !== COSE_SIGN1_TAG || !Array.isArray(outer.value) || outer.value.length !== 4)
        return fail("receipt is not a COSE_Sign1 message");
      const [protectedBytes, unprotected, payload, signature] = outer.value;
      if (!(protectedBytes instanceof Uint8Array))
        return fail("receipt is not a COSE_Sign1 message");
      if (payload !== null)
        return fail("receipt payload is attached; a receipt's payload must be detached");
      const headers = protectedBytes.length ? decodeReceiptItem(protectedBytes, false) : new CborMap([]);
      if (!(headers instanceof CborMap))
        return fail("protected header is not a map");
      if (headers.get(HDR_VDS) !== VDS_RFC9162_SHA256)
        return fail("receipt vds is not RFC9162_SHA256 (1)");
      const alg = headers.get(HDR_ALG);
      if (alg !== ALG_EDDSA && alg !== ALG_ES256)
        return fail("receipt alg is not EdDSA (-8) or ES256 (-7)");
      const keyType = spkiKeyType(publicKeySpki);
      if (alg === ALG_ES256 && keyType !== "p256")
        return fail("receipt alg ES256 needs an ECDSA P-256 key");
      if (alg === ALG_EDDSA && keyType !== "ed25519")
        return fail("receipt alg EdDSA needs an Ed25519 key");
      if (headers.has(HDR_CRIT)) {
        const crit = headers.get(HDR_CRIT);
        if (!Array.isArray(crit) || crit.length === 0 || !crit.every((label) => typeof label === "bigint" && headers.has(label) && UNDERSTOOD.has(label)))
          return fail("crit (label 2) names a header this verifier rejects");
      }
      if (!(unprotected instanceof CborMap))
        return fail("unprotected header is not a map");
      const vdp = unprotected.get(HDR_VDP);
      const proofs = vdp instanceof CborMap ? vdp.get(VDP_INCLUSION_PROOFS) : [];
      if (!Array.isArray(proofs) || proofs.length === 0)
        return fail("vdp has no inclusion proofs (key -1)");
      if (proofs.length > MAX_INCLUSION_PROOFS)
        return fail("too many inclusion proofs");
      const candidates = proofs.map((proof) => {
        if (!(proof instanceof Uint8Array))
          throw new SyntaxError("inclusion proof entry is not a byte string");
        return inclusionProof2(proof);
      });
      if (!(signature instanceof Uint8Array))
        return fail("signature is not a byte string");
      for (const { size, index, path: path2 } of candidates) {
        const root = await rootFromInclusion(leaf, index, size, path2);
        const verified = await verifySignature(alg, publicKeySpki, signature, producerEnvelopeSigningBytes(protectedBytes, root));
        if (verified === "unavailable")
          return {
            ok: false,
            reason: "this runtime cannot verify the receipt's algorithm",
            unavailable: true
          };
        if (verified)
          return { ok: true, protectedHeaders: headers };
      }
      return fail("receipt signature did not verify under the key");
    } catch (error) {
      return fail(`unreadable receipt: ${String(error)}`);
    }
  }
  async function verifySignature(alg, spki, signature, signed) {
    if (alg === ALG_EDDSA && !strictEd25519(spki.subarray(-32), signature))
      return false;
    const subtle = globalThis.crypto?.subtle;
    if (subtle === undefined)
      return "unavailable";
    const [importAlgorithm, verifyAlgorithm] = alg === ALG_EDDSA ? [{ name: "Ed25519" }, { name: "Ed25519" }] : alg === ALG_ES256 && signature.length === 64 ? [
      { name: "ECDSA", namedCurve: "P-256" },
      { name: "ECDSA", hash: "SHA-256" }
    ] : [];
    if (importAlgorithm === undefined || verifyAlgorithm === undefined)
      return false;
    let key;
    try {
      key = await subtle.importKey("spki", spki, importAlgorithm, false, ["verify"]);
    } catch {
      return await canImport(subtle, alg, importAlgorithm) ? false : "unavailable";
    }
    try {
      return await subtle.verify(verifyAlgorithm, key, signature, signed);
    } catch {
      return false;
    }
  }
  var REFERENCE_KEYS = new Map([
    [
      ALG_EDDSA,
      hexToBytes("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    ],
    [
      ALG_ES256,
      hexToBytes("3059301306072a8648ce3d020106082a8648ce3d030107034200046b71eb63d74b4e1796e296f523109ef03a86ff4eab8c912dda8ce08eaf9147e0f9af809305d94023605d22a4273b64848f851d1f9d95c01b4bd472c65e890455")
    ]
  ]);
  async function canImport(subtle, alg, algorithm) {
    try {
      await subtle.importKey("spki", REFERENCE_KEYS.get(alg), algorithm, false, ["verify"]);
      return true;
    } catch {
      return false;
    }
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/cosekey.js
  var KTY_OKP = 1;
  var KTY_AKP = 7;
  var ALG_EDDSA2 = -8;
  var ALG_MLDSA65 = -49;
  var ALG_MLDSA87 = -50;
  var ALGORITHMS = new Map([
    [ALG_EDDSA2, spec("EdDSA", KTY_OKP, 64, 32, [32])],
    [ALG_MLDSA65, spec("ML-DSA-65", KTY_AKP, 3309, 1952, [32], "ML-DSA-65")],
    [ALG_MLDSA87, spec("ML-DSA-87", KTY_AKP, 4627, 2592, [32, 48], "ML-DSA-87")]
  ]);
  function spec(name, kty, signatureSize, publicKeySize, kidSizes, webCrypto2) {
    return { name, kty, signatureSize, publicKeySize, kidSizes, webCrypto: webCrypto2 };
  }
  var utf83 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  function head2(major, n) {
    const m = major << 5;
    if (n < 24)
      return Uint8Array.of(m | n);
    if (n < 256)
      return Uint8Array.of(m | 24, n);
    if (n < 65536)
      return Uint8Array.of(m | 25, n >>> 8, n & 255);
    return Uint8Array.of(m | 26, n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255);
  }
  var int = (n) => n < 0 ? head2(1, -1 - n) : head2(0, n);
  var bytes = (b) => concat(head2(2, b.length), b);
  async function coseKeyThumbprint(key, hash2) {
    let input;
    if (key.kty === KTY_OKP)
      input = concat(Uint8Array.of(163, 1), int(KTY_OKP), Uint8Array.of(32), int(key.crv), Uint8Array.of(33), bytes(key.pub));
    else if (key.kty === KTY_AKP)
      input = concat(Uint8Array.of(163, 1), int(KTY_AKP), Uint8Array.of(3), int(key.alg), Uint8Array.of(32), bytes(key.pub));
    else
      return;
    const subtle = globalThis.crypto?.subtle;
    if (typeof subtle?.digest === "function")
      return new Uint8Array(await subtle.digest(hash2, input));
    return hash2 === "SHA-256" ? sha256(input) : undefined;
  }
  async function selectKey(kid, candidates) {
    const hash2 = kid.length === 32 ? "SHA-256" : kid.length === 48 ? "SHA-384" : undefined;
    if (hash2 === undefined)
      return { found: false };
    for (const original of candidates) {
      if (original.kty !== KTY_OKP && original.kty !== KTY_AKP)
        continue;
      const candidate = {
        ...original,
        pub: Uint8Array.from(original.pub)
      };
      const print = await coseKeyThumbprint(candidate, hash2);
      if (print === undefined)
        return { found: false, digestUnavailable: hash2 };
      if (print.length === kid.length && print.every((b, i) => b === kid[i]))
        return { found: true, key: candidate };
    }
    return { found: false };
  }

  class SignatureNotChecked extends Error {
    constructor(reason) {
      super(reason);
      this.name = "SignatureNotChecked";
    }
  }
  async function verifyWithKey(key, alg, message, signature) {
    const algSpec = ALGORITHMS.get(alg);
    const subtle = globalThis.crypto?.subtle;
    if (algSpec === undefined || key.kty !== algSpec.kty)
      return false;
    if (key.pub.length !== algSpec.publicKeySize || signature.length !== algSpec.signatureSize)
      return false;
    if (algSpec.webCrypto === undefined) {
      if (subtle === undefined)
        throw new SignatureNotChecked("this runtime has no WebCrypto");
      const imported2 = await subtle.importKey("spki", producerPublicKeySpki(key.pub), { name: "Ed25519" }, false, ["verify"]);
      return subtle.verify({ name: "Ed25519" }, imported2, signature, message);
    }
    if (key.alg !== alg)
      return false;
    if (subtle === undefined)
      throw new SignatureNotChecked("this runtime has no WebCrypto");
    let imported;
    try {
      imported = await subtle.importKey("raw-public", key.pub, { name: algSpec.webCrypto }, false, ["verify"]);
    } catch (error) {
      if (error?.name === "DataError")
        return false;
      throw new SignatureNotChecked(`this runtime's WebCrypto has no ${algSpec.name}`);
    }
    return subtle.verify({ name: algSpec.webCrypto }, imported, signature, message);
  }
  var snapshotKeys = (keys) => (keys ?? []).map((k) => ({ ...k, pub: Uint8Array.from(k.pub) }));

  // node_modules/@action-state-group/agent-action-capsule/dist/producer-envelope-verification.js
  var MAX_ENVELOPE_BYTES = 8192;
  var MAX_CONTAINER = 16;
  var KID_RULES = new Map([
    [
      ALG_EDDSA2,
      "protected kid (label 4) MUST be the raw 32-byte Ed25519 public key"
    ],
    [
      -49,
      "protected kid (label 4) MUST be the 32-byte SHA-256 COSE Key Thumbprint of the ML-DSA-65 key"
    ],
    [
      -50,
      "protected kid (label 4) MUST be the 32-byte SHA-256 or 48-byte SHA-384 COSE Key Thumbprint of the ML-DSA-87 key"
    ]
  ]);

  class Reader {
    data;
    offset = 0;
    constructor(data) {
      this.data = data;
    }
    byte() {
      const value = this.data[this.offset++];
      if (value === undefined)
        throw new SyntaxError("truncated CBOR");
      return value;
    }
    length(major) {
      const first = this.byte();
      if (first >>> 5 !== major)
        throw new SyntaxError("unexpected CBOR type");
      return Number(this.argument(first & 31));
    }
    bytes() {
      return this.take(this.length(2));
    }
    take(length) {
      const end = this.offset + length;
      if (end > this.data.length)
        throw new SyntaxError("truncated CBOR bytes");
      const value = this.data.slice(this.offset, end);
      this.offset = end;
      return value;
    }
    argument(add3) {
      if (add3 < 24)
        return BigInt(add3);
      const width = add3 === 24 ? 1 : add3 === 25 ? 2 : add3 === 26 ? 4 : add3 === 27 ? 8 : 0;
      if (width === 0)
        throw new SyntaxError("unsupported or indefinite CBOR length");
      let value = 0n;
      for (let i = 0;i < width; i += 1)
        value = value << 8n | BigInt(this.byte());
      if (value < [24n, 1n << 8n, 1n << 16n, 1n << 32n][add3 - 24])
        throw new SyntaxError("CBOR argument is not in its shortest form");
      return value;
    }
    item(depth = 0) {
      if (depth > 8)
        throw new SyntaxError("CBOR nesting too deep");
      const first = this.byte(), major = first >>> 5, add3 = first & 31;
      if (major === 7) {
        if (add3 >= 28)
          throw new SyntaxError("reserved or break CBOR value");
        const start = this.offset - 1;
        if (add3 === 24 && this.byte() < 32)
          throw new SyntaxError("non-preferred CBOR simple value");
        if (add3 > 24) {
          const raw = this.take(add3 === 25 ? 2 : add3 === 26 ? 4 : 8);
          const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
          if (add3 === 26 ? notShortest(view.getFloat32(0), fitsHalf2) : add3 === 27 && notShortest(view.getFloat64(0), (v) => Math.fround(v) === v))
            throw new SyntaxError("CBOR float is not in its shortest form");
        }
        return { opaque: `s${this.data.subarray(start, this.offset).join()}` };
      }
      const argument = this.argument(add3);
      if (major === 0 || major === 1)
        return { int: major === 0 ? argument : -1n - argument };
      const length = Number(argument);
      if (major === 2)
        return this.take(length);
      if (major === 3)
        return utf84.decode(this.take(length));
      if (major === 6)
        throw new SyntaxError("only the outer COSE_Sign1 may carry a CBOR tag");
      if (length > MAX_CONTAINER)
        throw new SyntaxError("CBOR container exceeds the element limit");
      const entries = [];
      const keys = new Set;
      for (let i = 0;i < length; i += 1) {
        const entry = identity(this.item(depth + 1));
        if (major === 4)
          entries.push(entry);
        else {
          if (keys.has(entry))
            throw new SyntaxError("duplicate CBOR map key");
          keys.add(entry);
          entries.push(JSON.stringify([entry, identity(this.item(depth + 1))]));
        }
      }
      if (major === 5)
        entries.sort();
      return { opaque: JSON.stringify([major === 4 ? "a" : "m", entries]) };
    }
  }
  function notShortest(value, fitsNarrower) {
    return Number.isNaN(value) || fitsNarrower(value);
  }
  function fitsHalf2(value) {
    const magnitude = Math.abs(value);
    if (magnitude === 0 || magnitude === Infinity)
      return true;
    if (magnitude > 65504)
      return false;
    const view = new DataView(new ArrayBuffer(8));
    view.setFloat64(0, magnitude);
    const exponent = (view.getUint16(0) >>> 4 & 2047) - 1023;
    return Number.isInteger(magnitude * 2 ** (exponent >= -14 ? 10 - exponent : 24));
  }
  function identity(value) {
    if (typeof value === "string")
      return `t${value}`;
    if (value instanceof Uint8Array)
      return `b${value.join()}`;
    return "int" in value ? `i${value.int}` : value.opaque;
  }
  var utf84 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  function protectedHeaderMap(data) {
    const reader = new Reader(data);
    const pairs = reader.length(5);
    if (pairs > 16)
      throw new SyntaxError("protected header has too many labels");
    const headers = new Map;
    for (let i = 0;i < pairs; i += 1) {
      const label = reader.item(1);
      if (typeof label !== "object" || !("int" in label))
        throw new SyntaxError("protected header label MUST be an integer");
      if (headers.has(label.int))
        throw new SyntaxError("duplicate protected header label");
      headers.set(label.int, reader.item(1));
    }
    if (reader.offset !== data.length)
      throw new SyntaxError("trailing CBOR data in protected header");
    return headers;
  }
  var uncheckedKeys = new WeakMap;
  async function verifyProducerEnvelope(capsuleId, data, keys = []) {
    const fail = (code, detail) => ({
      ok: false,
      findings: [{ code, detail }],
      capsuleId
    });
    if (!hex64.test(capsuleId))
      return fail("capsule_id_malformed", "capsule_id MUST be 64 lowercase hexadecimal characters");
    if (data.length > MAX_ENVELOPE_BYTES)
      return fail("envelope_too_large", `producer envelope is ${data.length} bytes; maximum is ${MAX_ENVELOPE_BYTES}`);
    data = Uint8Array.from(data);
    try {
      const reader = new Reader(data);
      if (reader.byte() !== 210 || reader.length(4) !== 4)
        throw new SyntaxError("top-level value MUST be tagged COSE_Sign1 with four array elements");
      const protectedBytes = reader.bytes();
      if (reader.byte() !== 160)
        throw new SyntaxError("unprotected header MUST be an empty map");
      const payload = reader.bytes();
      const signature = reader.bytes();
      if (reader.offset !== data.length)
        throw new SyntaxError("trailing CBOR data");
      const protectedHeaders = protectedHeaderMap(protectedBytes);
      const algorithmItem = protectedHeaders.get(1n);
      const alg = typeof algorithmItem === "object" && "int" in algorithmItem ? Number(algorithmItem.int) : undefined;
      const algSpec = alg === undefined ? undefined : ALGORITHMS.get(alg);
      if (alg === undefined || algSpec === undefined)
        return fail("envelope_algorithm_mismatch", "protected alg (label 1) MUST be EdDSA (-8), ML-DSA-65 (-49) or ML-DSA-87 (-50)");
      if (protectedHeaders.get(3n) !== CONTENT_TYPE)
        return fail("envelope_content_type_mismatch", `protected content type MUST be ${CONTENT_TYPE}`);
      const kid = protectedHeaders.get(4n);
      if (!(kid instanceof Uint8Array) || !algSpec.kidSizes.includes(kid.length))
        return fail("envelope_kid_invalid", KID_RULES.get(alg));
      if (protectedHeaders.size !== 3)
        return fail("envelope_protected_headers_invalid", "protected header MUST contain exactly alg, content type, and kid");
      if (!equalBytes(payload, hexToBytes(capsuleId)))
        return fail("envelope_payload_mismatch", "attached payload MUST equal the raw 32-byte Capsule ID");
      if (signature.length !== algSpec.signatureSize)
        return fail("envelope_signature_invalid", alg === ALG_EDDSA2 ? "Ed25519 signature MUST be 64 bytes" : `signature MUST be ${algSpec.signatureSize} bytes for alg ${alg}`);
      if (alg === ALG_EDDSA2) {
        const key = await globalThis.crypto.subtle.importKey("spki", producerPublicKeySpki(kid), { name: "Ed25519" }, false, ["verify"]);
        if (!await globalThis.crypto.subtle.verify({ name: "Ed25519" }, key, signature, producerEnvelopeSigningBytes(protectedBytes, payload)))
          return fail("envelope_signature_invalid", "Ed25519 signature verification failed");
        return {
          ok: true,
          findings: [],
          capsuleId,
          publicKey: Uint8Array.from(kid),
          alg,
          kid: Uint8Array.from(kid)
        };
      }
      const kidCopy = Uint8Array.from(kid);
      const failAfterKid = (code, detail) => ({
        ...fail(code, detail),
        kid: kidCopy
      });
      const notChecked = (reason, named) => {
        const result = {
          ok: false,
          findings: [],
          capsuleId,
          alg,
          kid: kidCopy,
          signatureNotChecked: reason
        };
        uncheckedKeys.set(result, named);
        return result;
      };
      const eligible = kid.length === 48 && digestCapability() !== "webcrypto" ? keys.filter((k) => k.kty === KTY_AKP && k.alg === alg && k.pub.length === algSpec.publicKeySize).map((k) => ({ ...k, pub: Uint8Array.from(k.pub) })) : [];
      const selection = await selectKey(kid, keys);
      if (!selection.found) {
        if (selection.digestUnavailable !== undefined) {
          if (eligible.length === 0)
            return failAfterKid("envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid");
          return notChecked(`this runtime has no ${selection.digestUnavailable} digest`, eligible);
        }
        return failAfterKid("envelope_key_unresolved", "no candidate key has the COSE Key Thumbprint in kid");
      }
      const selected = selection.key;
      if (selected.kty !== KTY_AKP || selected.alg !== alg)
        return failAfterKid("envelope_key_mismatch", `the key kid selects is kty ${selected.kty} alg ${selected.alg}; alg ${alg} needs an AKP key with that alg`);
      try {
        if (!await verifyWithKey(selected, alg, producerEnvelopeSigningBytes(protectedBytes, payload), signature))
          return failAfterKid("envelope_signature_invalid", `signature verification failed for alg ${alg}`);
      } catch (error) {
        if (error instanceof SignatureNotChecked)
          return notChecked(error.message, [selected]);
        throw error;
      }
      return {
        ok: true,
        findings: [],
        capsuleId,
        publicKey: Uint8Array.from(selected.pub),
        alg,
        kid: kidCopy
      };
    } catch (error) {
      return fail("envelope_malformed", String(error));
    }
  }
  var plainObject = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof JsonNumber);
  async function recordCapsuleId(record) {
    if (record.canonicalization_id !== "jcs")
      throw new TypeError("cannot recompute this canonicalization_id");
    const canonical = {};
    for (const [key, member] of Object.entries(record))
      if (key !== "capsule_id" && key !== "signature" && key !== "key_id")
        Object.defineProperty(canonical, key, {
          value: member,
          enumerable: true,
          writable: true,
          configurable: true
        });
    return sha256Hex(jcs(canonical));
  }
  function digitPairs(value, member) {
    if (typeof value !== "string" || !/^(?:[0-9A-Fa-f]{2})+$/u.test(value))
      throw new TypeError(`${member} is not hex`);
    return hexToBytes(value.toLowerCase());
  }
  async function namesKey(keyId, kid, alg, keys) {
    if (equalBytes(keyId, kid))
      return true;
    if (keyId.length === kid.length)
      return false;
    const hash2 = keyId.length === 32 ? "SHA-256" : keyId.length === 48 && alg === ALG_MLDSA87 ? "SHA-384" : undefined;
    if (hash2 === undefined)
      return false;
    for (const key of keys) {
      const print = await coseKeyThumbprint(key, hash2);
      if (print === undefined)
        return;
      if (equalBytes(print, keyId))
        return true;
    }
    return false;
  }
  async function verifyRecordSignature(record, keys = []) {
    try {
      return await gradeRecordSignature(record, keys);
    } catch (error) {
      return {
        verdict: "invalid",
        messages: [`unreadable record: ${errorText(error)}`]
      };
    }
  }
  function errorText(error) {
    return error instanceof Error ? `${error.name}: ${error.message}` : typeof error;
  }
  function idText(record) {
    const id = record.capsule_id;
    if (typeof id === "string")
      return id;
    if (id === undefined)
      return "<none>";
    return `<${id === null ? "null" : Array.isArray(id) ? "array" : typeof id}>`;
  }
  async function gradeRecordSignature(record, keys) {
    if (!plainObject(record))
      return { verdict: "invalid", messages: ["not a JSON object"] };
    if (nestedTooDeep(record))
      return { verdict: "invalid", messages: ["record is nested too deeply"] };
    const id = idText(record);
    const hasSignature = Object.hasOwn(record, "signature"), hasKeyId = Object.hasOwn(record, "key_id");
    if (!hasSignature && !hasKeyId)
      return { verdict: "unclaimed", messages: [] };
    if (hasSignature !== hasKeyId)
      return {
        verdict: "invalid",
        messages: [
          `capsule_id=${id}: only one of signature/key_id present -- malformed producer envelope`
        ]
      };
    let result;
    try {
      const signature = digitPairs(record.signature, "signature"), keyId = digitPairs(record.key_id, "key_id");
      result = await verifyProducerEnvelope(await recordCapsuleId(record), signature, keys);
      const { alg, kid, publicKey } = result;
      let keyMatches = false;
      if (alg === ALG_EDDSA2)
        keyMatches = publicKey !== undefined && equalBytes(publicKey, keyId);
      else if (alg !== undefined && kid !== undefined)
        keyMatches = await namesKey(keyId, kid, alg, publicKey === undefined ? uncheckedKeys.get(result) ?? [] : [{ kty: KTY_AKP, alg, crv: 0, pub: publicKey }]);
      if (result.ok && keyMatches === true)
        return { verdict: "authored", messages: [] };
      if (result.signatureNotChecked !== undefined && keyMatches !== false)
        return {
          verdict: "unchecked",
          messages: [
            `capsule_id=${id}: signature not checked: ${result.signatureNotChecked}`
          ]
        };
    } catch (error) {
      return {
        verdict: "invalid",
        messages: [
          `capsule_id=${id}: producer envelope malformed: ${errorText(error)}`
        ]
      };
    }
    const first = result?.findings[0];
    if (first?.code === "envelope_key_unresolved" || first?.code === "envelope_key_mismatch")
      return {
        verdict: "invalid",
        messages: [
          `capsule_id=${id}: producer envelope key not resolved (${first.code}): ${first.detail}`
        ]
      };
    const kind = result?.kid !== undefined && result.alg !== ALG_EDDSA2 ? "ML-DSA" : "Ed25519";
    return {
      verdict: "invalid",
      messages: [
        `capsule_id=${id}: self-attested ${kind} signature does not verify against key_id`
      ]
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/composed.js
  var COMPOSED_KIND = "composed/v1";
  async function signatureState(verifier, value) {
    if (verifier === undefined)
      return "signature_unverified";
    const state = await verifier(value);
    return state === "verified" || state === "invalid" ? state : "signature_unverified";
  }
  var object4 = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  var isString = (value) => typeof value === "string";
  var LABEL = /^[A-Za-z0-9._:-]{1,128}$/u;
  var isLabel = (value) => isString(value) && LABEL.test(value);
  var OUTCOME_BODY = {
    artifact: "bundle",
    refusal: "refusal",
    absence: "absence"
  };
  var BODY_KEYS = ["bundle", "history", "refusal", "absence"];
  var JOIN_BASES = new Set([
    "pre_agreed_identifier",
    "shared_artifact_digest",
    "issued_receipt",
    "same_interval",
    "controller_binding",
    "same_key"
  ]);
  var HISTORY_BASES = new Set(["controller_binding", "same_key"]);
  var HISTORY_PROFILES = new Set([
    "evidence-interop/0",
    "evidence-interop/1",
    "evidence-interop/2"
  ]);
  var ENVELOPE_SIGNED = [
    "profile",
    "request_digest",
    "subject",
    "derivation",
    "anchor",
    "artifact_digest",
    "verification",
    "responder",
    "issued_at"
  ];
  var JOIN_STATES = new Set(["agree", "mismatch", "unjoined", "one_sided"]);
  var ok2 = (value) => ({ ok: true, value });
  var bad = (reason) => ({ ok: false, reason });
  function validPointer(pointer) {
    if (pointer === "")
      return true;
    if (pointer[0] !== "/")
      return false;
    for (let i = 0;i < pointer.length; i++)
      if (pointer[i] === "~" && (i + 1 >= pointer.length || pointer[i + 1] !== "0" && pointer[i + 1] !== "1"))
        return false;
    return true;
  }
  function resolvePointer(document, pointer) {
    if (!validPointer(pointer))
      return { ok: false };
    if (pointer === "")
      return { ok: true, value: document };
    let current = document;
    for (const raw of pointer.slice(1).split("/")) {
      const token = raw.replaceAll("~1", "/").replaceAll("~0", "~");
      if (Array.isArray(current)) {
        if (!/^(0|[1-9][0-9]*)$/u.test(token))
          return { ok: false };
        const index = Number(token);
        if (index >= current.length)
          return { ok: false };
        current = current[index];
      } else if (object4(current)) {
        if (!Object.hasOwn(current, token))
          return { ok: false };
        current = current[token];
      } else
        return { ok: false };
    }
    return { ok: true, value: current };
  }
  function optionalArray(value, key) {
    if (!Object.hasOwn(value, key))
      return;
    const raw = value[key];
    return Array.isArray(raw) ? raw : null;
  }
  function labelArray(value, key) {
    const list = optionalArray(value, key);
    if (list === null)
      return bad(key);
    const labels = [];
    for (const raw of list ?? []) {
      if (!isLabel(raw))
        return bad(key);
      labels.push(raw);
    }
    return ok2(labels);
  }
  function parseMember(raw, observers) {
    if (!object4(raw))
      return bad("not_an_object");
    const { id, observer, request_digest: requestDigest, outcome, digest } = raw;
    if (!isLabel(id))
      return bad("id");
    if (!isLabel(observer))
      return bad("observer");
    if (!observers.has(observer))
      return bad("observer_undeclared");
    if (!isHex64(requestDigest))
      return bad("request_digest");
    if (!isHex64(digest))
      return bad("digest");
    if (!isString(outcome) || !Object.hasOwn(OUTCOME_BODY, outcome))
      return bad("outcome");
    let bodyKey = OUTCOME_BODY[outcome];
    if (outcome === "artifact" && Object.hasOwn(raw, "history")) {
      if (Object.hasOwn(raw, "bundle"))
        return bad("artifact_body_conflict");
      bodyKey = "history";
    }
    for (const other of BODY_KEYS)
      if (other !== bodyKey && Object.hasOwn(raw, other))
        return bad("body_outcome_conflict");
    if (Object.hasOwn(raw, "response") && bodyKey === "history")
      return bad("history_response");
    let response;
    if (Object.hasOwn(raw, "response")) {
      const value = raw.response;
      if (outcome !== "artifact" || !object4(value) || !isHex64(value.request_digest) || !isHex64(value.artifact_digest))
        return bad("response");
      response = value;
    }
    const member = {
      id,
      observer,
      requestDigest,
      outcome,
      digest,
      ...response === undefined ? {} : { response }
    };
    if (!Object.hasOwn(raw, bodyKey))
      return ok2(member);
    const body = raw[bodyKey];
    if (!object4(body))
      return bad("body");
    if (outcome === "refusal") {
      if (!isHex64(body.request_digest) || !isString(body.reason) || !isString(body.issued_at))
        return bad("refusal_body");
    } else if (bodyKey === "history") {
      if (!historyShape(body))
        return bad("history_body");
      return ok2({ ...member, body, history: true });
    } else if (outcome === "absence") {
      const window = body.window;
      if (!isHex64(body.request_digest) || !object4(window) || !isString(window.from) || !isString(window.to))
        return bad("absence_body");
      if (Object.hasOwn(body, "route") && !isString(body.route))
        return bad("absence_body");
      if (Object.hasOwn(body, "commitment") && !isHex64(body.commitment))
        return bad("absence_body");
    }
    return ok2({ ...member, body });
  }
  function historyShape(body) {
    const env = body.envelope;
    if (!object4(env))
      return false;
    const subject = env.subject;
    const anchor = env.anchor;
    return object4(subject) && Object.keys(subject).length === 1 && Object.hasOwn(subject, "full_history") && subject.full_history === null && Object.hasOwn(env, "derivation") && isHex64(env.responder) && isString(env.sig) && decodeCose(env.artifact) !== undefined && isHex64(env.artifact_digest) && isHex64(env.request_digest) && object4(anchor) && isHex64(anchor.digest) && decodeCose(body.anchor_checkpoint) !== undefined;
  }
  function parseJoin(raw, members) {
    if (!object4(raw))
      return bad("not_an_object");
    const pair = raw.members;
    if (!Array.isArray(pair) || pair.length !== 2)
      return bad("members");
    for (const id of pair)
      if (!isLabel(id) || !members.has(id))
        return bad("members");
    const [first, second] = pair;
    if (!(first < second))
      return bad("members_order");
    const { basis, state } = raw;
    if (!isString(basis) || !JOIN_BASES.has(basis))
      return bad("basis");
    if (!isString(state) || !JOIN_STATES.has(state))
      return bad("state");
    let pointer;
    if (Object.hasOwn(raw, "pointer")) {
      if (!isString(raw.pointer) || !validPointer(raw.pointer))
        return bad("pointer");
      pointer = raw.pointer;
    }
    let identifier;
    if (Object.hasOwn(raw, "identifier_digest")) {
      if (!isHex64(raw.identifier_digest))
        return bad("identifier_digest");
      identifier = raw.identifier_digest;
    }
    const compare2 = [];
    let compareCarried = false;
    if (Object.hasOwn(raw, "compare")) {
      const list = raw.compare;
      if (!Array.isArray(list) || list.length === 0)
        return bad("compare");
      for (const item of list) {
        if (!isString(item) || !validPointer(item))
          return bad("compare");
        compare2.push(item);
      }
      compareCarried = true;
    }
    if (basis === "same_key" && (pointer !== undefined || identifier !== undefined || compareCarried))
      return bad("same_key_members");
    return ok2({
      members: [first, second],
      basis,
      state,
      ...pointer === undefined ? {} : { pointer },
      ...identifier === undefined ? {} : { identifier },
      compare: compare2,
      compareCarried
    });
  }
  var joinKey = (j) => {
    const key = `${j.members[0]}\x00${j.members[1]}\x00${j.basis}`;
    return j.pointer === undefined ? key : `${key}\x00${j.pointer}`;
  };
  function parseComposed(raw) {
    if (!object4(raw))
      return bad("not_an_object");
    const digest = raw.composed_digest;
    if (!isHex64(digest))
      return bad("composed_digest");
    const observerList = raw.observers;
    if (!Array.isArray(observerList) || observerList.length === 0)
      return bad("observers");
    const observerIds = new Set;
    const observers = [];
    for (const [i, o] of observerList.entries()) {
      if (!object4(o) || !isLabel(o.id) || !isString(o.role) || !isString(o.custody_domain))
        return bad(`observer:${i}`);
      if (observerIds.has(o.id))
        return bad(`observer_id_duplicate:${o.id}`);
      observerIds.add(o.id);
      observers.push({ id: o.id, role: o.role, custodyDomain: o.custody_domain });
    }
    const memberList = raw.members;
    if (!Array.isArray(memberList) || memberList.length === 0)
      return bad("members");
    const memberIds = new Set;
    const members = [];
    for (const [i, rawMember] of memberList.entries()) {
      const parsed = parseMember(rawMember, observerIds);
      if (!parsed.ok)
        return bad(`member:${i}:${parsed.reason}`);
      if (memberIds.has(parsed.value.id))
        return bad(`member_id_duplicate:${parsed.value.id}`);
      memberIds.add(parsed.value.id);
      members.push(parsed.value);
    }
    const joinList = optionalArray(raw, "joins");
    if (joinList === null)
      return bad("joins");
    const seen = new Set;
    const joins = [];
    for (const [i, rawJoin] of (joinList ?? []).entries()) {
      const parsed = parseJoin(rawJoin, memberIds);
      if (!parsed.ok)
        return bad(`join:${i}:${parsed.reason}`);
      const key = joinKey(parsed.value);
      if (seen.has(key))
        return bad(`join_duplicate:${i}`);
      seen.add(key);
      joins.push(parsed.value);
    }
    const notRequested = labelArray(raw, "not_requested");
    if (!notRequested.ok)
      return notRequested;
    for (const id of notRequested.value)
      if (memberIds.has(id))
        return bad(`not_requested_is_member:${id}`);
    const missing = labelArray(raw, "missing");
    if (!missing.ok)
      return missing;
    return ok2({
      members,
      observers,
      joins,
      notRequested: notRequested.value,
      missing: missing.value,
      digest
    });
  }
  function composedBlockProblem(raw) {
    const parsed = parseComposed(raw);
    return parsed.ok ? undefined : parsed.reason;
  }
  var utf85 = new TextEncoder;
  function octetCompare(a, b) {
    const x = utf85.encode(a);
    const y = utf85.encode(b);
    for (let i = 0;i < Math.min(x.length, y.length); i++)
      if (x[i] !== y[i])
        return x[i] - y[i];
    return x.length - y.length;
  }
  function composedDigestPreimage(raw) {
    const parsed = parseComposed(raw);
    if (!parsed.ok)
      throw new TypeError(`composed/v1 block malformed: ${parsed.reason}`);
    const block = parsed.value;
    const byId = (items) => [...items].sort((a, b) => octetCompare(a.id, b.id));
    return jcs({
      kind: COMPOSED_KIND,
      members: byId(block.members).map((m) => ({
        id: m.id,
        observer: m.observer,
        request_digest: m.requestDigest,
        outcome: m.outcome,
        digest: m.digest
      })),
      observers: byId(block.observers).map((o) => ({
        id: o.id,
        role: o.role,
        custody_domain: o.custodyDomain
      })),
      joins: [...block.joins].sort((a, b) => octetCompare(joinKey(a), joinKey(b))).map((j) => ({
        members: [j.members[0], j.members[1]],
        basis: j.basis,
        state: j.state,
        ...j.pointer === undefined ? {} : { pointer: j.pointer },
        ...j.identifier === undefined ? {} : { identifier_digest: j.identifier },
        ...j.compareCarried ? { compare: [...j.compare] } : {}
      })),
      not_requested: [...block.notRequested].sort(octetCompare)
    });
  }
  async function composedDigest(raw) {
    return sha256Hex(composedDigestPreimage(raw));
  }
  function rootRecord(m) {
    if (m?.body === undefined || m.history === true)
      return;
    const root = m.body.root;
    if (!isString(root))
      return;
    const records = m.body.records;
    if (!Array.isArray(records))
      return;
    for (const record of records)
      if (object4(record) && record.capsule_id === root)
        return record;
    return;
  }
  function sameJcs(a, b) {
    try {
      const x = jcs(a);
      const y = jcs(b);
      return x.length === y.length && x.every((byte, i) => byte === y[i]);
    } catch {
      return false;
    }
  }
  async function identifierMatches(record, pointer, digest) {
    const value = resolvePointer(record, pointer);
    if (!value.ok || !isString(value.value))
      return false;
    return await sha256Hex(utf85.encode(value.value)) === digest;
  }
  var isEmptyHistory = (body) => Array.isArray(body.records) && body.records.length === 0 && !Object.hasOwn(body, "root");
  function ed25519Keys(record) {
    if (!Object.hasOwn(record, "key_types"))
      return true;
    const types = record.key_types;
    return Array.isArray(types) && types.length === 2 && types[0] === "ed25519" && types[1] === "ed25519";
  }
  function implemented(record) {
    const want = record.claim === "same_organization_credentialed" ? "dual_signature_credential/0" : "dual_signature/0";
    return record.method === want && ed25519Keys(record);
  }
  var SIGNATURE_HEX = /^[0-9a-f]{128}$/u;
  async function bindingReport(record, times, statements) {
    let octets;
    try {
      octets = jcs(record);
    } catch {
      const types = record.key_types;
      const shaped = !Object.hasOwn(record, "key_types") || Array.isArray(types) && types.length === 2 && isString(types[0]) && isString(types[1]);
      if (!shaped || ed25519Keys(record))
        return { wellFormed: false };
      const standin = { ...record };
      if (Array.isArray(record.sigs))
        standin.sigs = record.sigs.map((e) => object4(e) && Object.hasOwn(e, "sig") ? { ...e, sig: "" } : e);
      try {
        jcs(standin);
      } catch {
        return { wellFormed: false };
      }
      return bindingReport(standin, times, statements);
    }
    const report = await verifyBinding(octets, times, {
      revocations: statements
    });
    if (Object.hasOwn(record, "key_types")) {
      const list = record.key_types;
      if (!Array.isArray(list) || list.length !== 2 || !isString(list[0]) || !isString(list[1]))
        return { report, wellFormed: false };
    }
    if (!isString(record.nonce) || record.nonce === "")
      return { report, wellFormed: false };
    if (Array.isArray(record.sigs) && ed25519Keys(record)) {
      for (const entry of record.sigs)
        if (!object4(entry) || !isString(entry.sig) || !SIGNATURE_HEX.test(entry.sig))
          return { report, wellFormed: false };
    }
    let formReport = report;
    if (!ed25519Keys(record)) {
      const subject = { ...record };
      delete subject.key_types;
      try {
        formReport = await verifyBinding(jcs(subject), [], {});
      } catch {
        return { report, wellFormed: false };
      }
    }
    return {
      report,
      wellFormed: formReport.properties[PROPERTY_FORM] === STATUS_PASS
    };
  }
  async function bindingDigest(record) {
    const { sigs: _sigs, ...rest } = record;
    try {
      return await sha256Hex(jcs(rest));
    } catch {
      return;
    }
  }
  async function controllerBindingLink(j, a, b, options) {
    if (j.identifier === undefined)
      return { linked: false, derivable: false };
    const times = a.at !== undefined && b.at !== undefined ? [a.at, b.at] : [];
    const statements = [];
    for (const statement of options.bindingRevocations ?? [])
      try {
        statements.push(jcs(statement));
      } catch {}
    let derivable = false;
    for (const record of options.controllerBindings ?? []) {
      if (!object4(record))
        continue;
      if (await bindingDigest(record) !== j.identifier)
        continue;
      const { report, wellFormed: wellFormed2 } = await bindingReport(record, times, statements);
      if (!wellFormed2) {
        derivable = true;
        continue;
      }
      if (!implemented(record))
        continue;
      derivable = true;
      if (report !== undefined && a.key !== undefined && b.key !== undefined && bindingAppliesTo(report, a.key, b.key))
        return { linked: true, derivable: true };
    }
    return { linked: false, derivable };
  }
  var bytesToHex3 = (bytes2) => Array.from(bytes2, (b) => b.toString(16).padStart(2, "0")).join("");
  async function verifiedSigner(record, keys) {
    const { verdict } = await verifyRecordSignature(record, keys);
    if (verdict !== "authored" || !isString(record.key_id))
      return;
    const keyId = record.key_id.toLowerCase();
    const hash2 = keyId.length === 96 ? "SHA-384" : "SHA-256";
    for (const key of keys) {
      if (key.kty !== KTY_AKP)
        continue;
      const print = await coseKeyThumbprint(key, hash2);
      if (print === undefined || bytesToHex3(print) !== keyId)
        continue;
      const sha2564 = await coseKeyThumbprint(key, "SHA-256");
      if (sha2564 === undefined)
        return;
      return { kind: "akp", id: bytesToHex3(sha2564) };
    }
    return { kind: "ed25519", id: keyId };
  }
  async function signerSide(record, keys) {
    const signer = await verifiedSigner(record, keys);
    const key = record.key_id;
    if (signer === undefined || !isString(key))
      return;
    return {
      key,
      ...signer.kind === "akp" ? { signer: signer.id } : {},
      at: parseRecordTime(record.timestamp)
    };
  }
  async function keySides(j, members, views, checkpoints, keys) {
    const sides = [];
    for (const m of members) {
      const found = await memberKey(m, views, checkpoints, keys);
      if (found === undefined)
        return;
      if (j.basis === "controller_binding" && j.pointer !== undefined && m.history !== true) {
        const record = rootRecord(m);
        if (record !== undefined) {
          const value = resolvePointer(record, j.pointer);
          if (!value.ok || value.value !== found.side.key)
            return;
        }
      }
      sides.push(found.side);
    }
    return sides;
  }
  async function memberKey(m, views, checkpoints, keys) {
    if (m.body === undefined)
      return;
    if (m.history === true) {
      const view = views.get(m.id);
      return view === undefined ? undefined : { side: { key: view.key, at: view.at }, source: "history" };
    }
    if (isEmptyHistory(m.body)) {
      const checkpoint = checkpoints.get(m.id);
      return checkpoint === undefined ? undefined : {
        side: {
          key: checkpoint.keyId,
          at: parseRecordTime(checkpoint.timestamp)
        },
        source: "log_checkpoint"
      };
    }
    const record = rootRecord(m);
    if (record === undefined)
      return;
    if (Object.hasOwn(record, "signature") || Object.hasOwn(record, "key_id")) {
      const side = await signerSide(record, keys);
      return side === undefined ? undefined : { side, source: "record_signature" };
    }
    const signed = await recordLoggedUnderCheckpoint(m.body, record.capsule_id);
    if (signed === undefined || !isString(signed.key_id))
      return;
    return {
      side: { key: signed.key_id, at: parseRecordTime(signed.timestamp) },
      source: "log_checkpoint"
    };
  }
  async function keySources(j, byId, views, checkpoints, keys) {
    if (!HISTORY_BASES.has(j.basis))
      return;
    const out = [];
    for (const id of j.members) {
      const m = byId.get(id);
      const found = m.outcome === "artifact" ? await memberKey(m, views, checkpoints, keys) : undefined;
      out.push({ member: id, source: found?.source ?? "none" });
    }
    return out;
  }
  function joinKeys(j, members, sides) {
    if (j.basis !== "same_key")
      return {};
    const byMember = new Map(members.map((m, i) => [m.id, sides[i].key]));
    return {
      keys: j.members.map((member) => ({ member, key: byMember.get(member) }))
    };
  }
  async function keyedLink(j, a, b, options) {
    if (j.basis === "same_key")
      return {
        linked: a.key !== undefined && b.key !== undefined && (a.signer ?? a.key) === (b.signer ?? b.key),
        derivable: true
      };
    return controllerBindingLink(j, a, b, options);
  }
  async function derivedState(j, byId, missing, checkpoints, views, options) {
    const a = byId.get(j.members[0]);
    const b = byId.get(j.members[1]);
    if ([a, b].some((m) => m.outcome === "artifact" && missing.has(m.id) && m.body === undefined))
      return { differences: [] };
    const histories = [a, b].filter((m) => m.history === true);
    if (histories.length > 0 && (!HISTORY_BASES.has(j.basis) || histories.some((m) => !views.has(m.id))))
      return { differences: [] };
    const withRecords = [];
    const empty = [];
    for (const m of [a, b]) {
      if (m.outcome !== "artifact")
        continue;
      if (m.history !== true && m.body !== undefined && isEmptyHistory(m.body))
        empty.push(m);
      else
        withRecords.push(m);
    }
    const keyed = HISTORY_BASES.has(j.basis);
    if (withRecords.length === 0)
      return { derived: "unjoined", differences: [] };
    if (withRecords.length === 1) {
      if (empty.length === 0 || !keyed)
        return { derived: "one_sided", differences: [] };
      const sides = await keySides(j, [withRecords[0], empty[0]], views, checkpoints, options.candidateKeys ?? []);
      if (sides === undefined)
        return { differences: [] };
      const { linked, derivable } = await keyedLink(j, sides[0], sides[1], options);
      if (!derivable)
        return { differences: [] };
      if (linked)
        return { derived: "one_sided", differences: [] };
      return {
        derived: "unjoined",
        differences: [],
        ...joinKeys(j, [withRecords[0], empty[0]], sides)
      };
    }
    if (keyed) {
      const sides = await keySides(j, [a, b], views, checkpoints, options.candidateKeys ?? []);
      if (sides === undefined)
        return { differences: [] };
      const { linked, derivable } = await keyedLink(j, sides[0], sides[1], options);
      if (!derivable)
        return { differences: [] };
      if (!linked)
        return {
          derived: "unjoined",
          differences: [],
          ...joinKeys(j, [a, b], sides)
        };
    } else {
      const ra = rootRecord(a);
      const rb = rootRecord(b);
      if (ra === undefined || rb === undefined)
        return { differences: [] };
      let linked;
      if (j.basis === "pre_agreed_identifier") {
        linked = j.pointer !== undefined && j.identifier !== undefined && await identifierMatches(ra, j.pointer, j.identifier) && await identifierMatches(rb, j.pointer, j.identifier);
      } else if (j.basis === "shared_artifact_digest") {
        linked = false;
        if (j.pointer !== undefined) {
          const va = resolvePointer(ra, j.pointer);
          const vb = resolvePointer(rb, j.pointer);
          linked = va.ok && vb.ok && isString(va.value) && isString(vb.value) && va.value === vb.value;
        }
      } else {
        return { differences: [] };
      }
      if (!linked)
        return { derived: "unjoined", differences: [] };
    }
    const differences = [];
    const resolveIn = (m, pointer) => {
      const record = rootRecord(m);
      return record === undefined ? { ok: false } : resolvePointer(record, pointer);
    };
    for (const pointer of j.compare) {
      const va = resolveIn(a, pointer);
      const vb = resolveIn(b, pointer);
      if (va.ok && vb.ok && sameJcs(va.value, vb.value))
        continue;
      differences.push({
        pointer,
        values: [
          va.ok ? { member: a.id, resolved: true, value: va.value } : { member: a.id, resolved: false },
          vb.ok ? { member: b.id, resolved: true, value: vb.value } : { member: b.id, resolved: false }
        ]
      });
    }
    return differences.length > 0 ? { derived: "mismatch", differences } : { derived: "agree", differences: [] };
  }
  function historyTimes(j, byId, views) {
    const a = byId.get(j.members[0]);
    const b = byId.get(j.members[1]);
    for (const [history, other] of [
      [a, b],
      [b, a]
    ]) {
      const view = views.get(history.id);
      if (view === undefined)
        continue;
      const record = rootRecord(other);
      if (record === undefined)
        return;
      const stated = record.timestamp;
      const at = parseRecordTime(stated);
      if (at === undefined || !isString(stated))
        return;
      return {
        history: history.id,
        historyTime: view.time,
        record: other.id,
        recordTime: stated,
        relation: view.at < at ? "before" : view.at > at ? "after" : "equal"
      };
    }
    return;
  }
  async function corroboration(j, derived, byId, observers, keys) {
    if (derived !== "agree")
      return { members: j.members, result: "not_applicable" };
    const a = byId.get(j.members[0]);
    const b = byId.get(j.members[1]);
    const reasons = [];
    if (a.observer === b.observer)
      reasons.push("same_observer");
    if (observers.get(a.observer)?.custodyDomain === observers.get(b.observer)?.custodyDomain)
      reasons.push("same_custody_domain");
    const keyA = rootRecord(a)?.key_id;
    const keyB = rootRecord(b)?.key_id;
    if (isString(keyA) && isString(keyB) && keyA === keyB)
      reasons.push("same_key_id");
    if (j.basis === "controller_binding")
      reasons.push("controller_binding");
    if (j.basis === "same_key")
      reasons.push("same_key");
    if (reasons.length === 0) {
      const [x, y] = await Promise.all([a, b].map((m) => verifiedSigner(rootRecord(m) ?? {}, keys)));
      if (x !== undefined && x.kind === y?.kind && x.id === y.id)
        reasons.push("same_key");
    }
    if (reasons.length > 0)
      return {
        members: j.members,
        result: "redundant",
        reason: reasons[0],
        reasons,
        report: "redundant, not corroborating"
      };
    return {
      members: j.members,
      result: "corroborating",
      qualifier: "custody_declared"
    };
  }
  async function verifyMember(m, declaredMissing, verifyMemberBundle, checkpoints, options) {
    const closure = [];
    const failed = [];
    const withheld = [];
    const findings = [];
    const base = { id: m.id, observer: m.observer, outcome: m.outcome };
    if (declaredMissing && m.body === undefined)
      return {
        member: {
          ...base,
          body: "declared_missing",
          digest: "not_shown",
          findings
        },
        closure,
        failed,
        withheld
      };
    if (m.body === undefined) {
      closure.push(`member_body_absent:${m.id}`);
      findings.push("member_body_absent");
      return {
        member: { ...base, body: "absent", digest: "not_shown", findings },
        closure,
        failed,
        withheld
      };
    }
    if (declaredMissing)
      closure.push(`missing_member_carries_body:${m.id}`);
    let computed;
    let bundle;
    let history;
    if (m.history === true) {
      const checked = await verifyHistory(m);
      computed = checked.computed;
      history = checked.history;
      findings.push(...checked.findings);
      failed.push(...checked.failed);
      withheld.push(...checked.withheld);
    } else if (m.outcome === "artifact") {
      const verification = await verifyMemberBundle(m.body);
      computed = verification.bundleDigest;
      bundle = {
        graphClosure: verification.graphClosure,
        intervalCoverage: verification.intervalCoverage,
        perRecordMembership: verification.perRecordMembership,
        ...verification.history === undefined ? {} : { history: verification.history }
      };
      if (verification.emptyHistoryCheckpoint !== undefined)
        checkpoints.set(m.id, verification.emptyHistoryCheckpoint);
      if (m.response !== undefined) {
        if (m.response.request_digest !== m.requestDigest) {
          findings.push("response_request_digest_mismatch");
          failed.push(`member_response_request_digest_mismatch:${m.id}`);
        }
        if (m.response.artifact_digest !== m.digest) {
          findings.push("response_artifact_digest_mismatch");
          failed.push(`member_response_artifact_digest_mismatch:${m.id}`);
        }
      }
    } else {
      try {
        computed = await jsonDigest(m.body);
      } catch {
        computed = undefined;
      }
      if (m.body.request_digest !== m.requestDigest) {
        findings.push("request_digest_mismatch");
        failed.push(`member_request_digest_mismatch:${m.id}`);
      }
    }
    let digest = "reproduced";
    if (computed === undefined || computed !== m.digest) {
      digest = "mismatch";
      findings.push("member_digest_mismatch");
      closure.push(`member_digest_mismatch:${m.id}`);
      if (history !== undefined) {
        const { key: _key, time: _time, ...rest } = history;
        history = rest;
      }
    }
    let refusalSignature;
    if (m.outcome === "refusal") {
      refusalSignature = await signatureState(options.refusalSignature, m.body);
      if (refusalSignature === "invalid") {
        findings.push("refusal_signature_invalid");
        failed.push(`refusal_signature_invalid:${m.id}`);
      } else if (refusalSignature === "signature_unverified")
        withheld.push(`refusal_signature_unverified:${m.id}`);
    }
    let responseSignature;
    if (m.response !== undefined) {
      responseSignature = await signatureState(options.responseSignature, m.response);
      if (responseSignature === "invalid") {
        findings.push("response_signature_invalid");
        failed.push(`response_signature_invalid:${m.id}`);
      } else if (responseSignature === "signature_unverified")
        withheld.push(`response_signature_unverified:${m.id}`);
    }
    return {
      member: {
        ...base,
        body: "carried",
        digest,
        findings,
        ...bundle === undefined ? {} : { bundle },
        ...refusalSignature === undefined ? {} : { refusalSignature },
        ...responseSignature === undefined ? {} : { responseSignature },
        ...history === undefined ? {} : { history }
      },
      closure,
      failed,
      withheld
    };
  }
  var hexBytes2 = (value) => Uint8Array.from(value.match(/../gu) ?? [], (byte) => Number.parseInt(byte, 16));
  function artifactAnchor(artifact) {
    try {
      const value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(artifact));
      if (!object4(value))
        return;
      const again = jcs(value);
      if (again.length !== artifact.length || !again.every((byte, i) => byte === artifact[i]))
        return;
      return value.anchor;
    } catch {
      return;
    }
  }
  async function checkpointTime(cose) {
    const verify = await loadCheckpointMetadata();
    if (verify === undefined)
      return { state: "unverified" };
    let outer;
    try {
      outer = decodeWellFormedItem(cose, true);
    } catch {
      return { state: "invalid" };
    }
    if (!(outer instanceof CborTag) || outer.tag !== 18n || !Array.isArray(outer.value) || outer.value.length !== 4 || !(outer.value[1] instanceof CborMap) || outer.value[1].entries.length !== 0)
      return { state: "invalid" };
    const stated = (await signedCheckpointFields(cose, verify))?.timestamp;
    return isString(stated) && parseRecordTime(stated) !== undefined ? { timestamp: stated, state: "verified" } : { state: "invalid" };
  }
  async function verifyHistory(m) {
    const body = m.body;
    const env = body.envelope;
    const anchorDigest = env.anchor.digest;
    let computed;
    try {
      computed = await jsonDigest(env);
    } catch {
      computed = undefined;
    }
    let envelopeSignature = "signature_unverified";
    if (isString(env.profile) && HISTORY_PROFILES.has(env.profile)) {
      const signed = {};
      for (const name of ENVELOPE_SIGNED)
        if (Object.hasOwn(env, name))
          signed[name] = env[name];
      let signingInput;
      try {
        signingInput = jcs(signed);
      } catch {
        signingInput = undefined;
      }
      const sig = env.sig;
      if (signingInput === undefined || !SIGNATURE_HEX.test(sig))
        envelopeSignature = "invalid";
      else
        try {
          envelopeSignature = await verifyEd25519Strict(hexBytes2(env.responder), hexBytes2(sig), signingInput) ? "verified" : "invalid";
        } catch {
          envelopeSignature = "signature_unverified";
        }
    }
    const artifact = decodeCose(env.artifact) ?? new Uint8Array;
    const artifactDigest = await sha256Hex(artifact) === env.artifact_digest ? "matches" : "mismatch";
    const requestDigest = env.request_digest === m.requestDigest ? "matches" : "mismatch";
    const anchor = artifactAnchor(artifact);
    const artifactAnchorState = isString(anchor) && anchor === anchorDigest ? "matches" : "mismatch";
    const checkpoint = decodeCose(body.anchor_checkpoint) ?? new Uint8Array;
    let anchorCheckpoint;
    let timestamp;
    if (await sha256Hex(checkpoint) !== anchorDigest)
      anchorCheckpoint = "mismatch";
    else
      ({ timestamp, state: anchorCheckpoint } = await checkpointTime(checkpoint));
    const findings = [];
    const failed = [];
    const withheld = [];
    for (const [state, finding] of [
      [envelopeSignature, "history_envelope_signature_invalid"],
      [artifactDigest, "history_artifact_digest_mismatch"],
      [requestDigest, "history_request_digest_mismatch"],
      [artifactAnchorState, "history_artifact_anchor_mismatch"],
      [anchorCheckpoint, `history_anchor_checkpoint_${anchorCheckpoint}`]
    ])
      if (state === "invalid" || state === "mismatch") {
        findings.push(finding);
        failed.push(`${finding}:${m.id}`);
      }
    if (envelopeSignature === "signature_unverified")
      withheld.push(`history_signature_unverified:${m.id}`);
    if (anchorCheckpoint === "unverified")
      withheld.push(`history_anchor_checkpoint_unverified:${m.id}`);
    const view = failed.length === 0 && withheld.length === 0 && timestamp !== undefined ? { key: env.responder, time: timestamp } : {};
    return {
      ...computed === undefined ? {} : { computed },
      history: {
        derivation: env.derivation,
        envelopeSignature,
        artifactDigest,
        requestDigest,
        artifactAnchor: artifactAnchorState,
        anchorCheckpoint,
        ...view
      },
      findings,
      failed,
      withheld
    };
  }
  function sortedUnique(values) {
    return [...new Set(values)].sort(octetCompare);
  }
  async function verifyComposed(raw, verifyMemberBundle, given = {}) {
    const options = {
      ...given,
      candidateKeys: snapshotKeys(given.candidateKeys)
    };
    const parsed = parseComposed(raw);
    if (!parsed.ok)
      return {
        status: "fail",
        malformed: true,
        findings: [`composed_block_malformed:${parsed.reason}`]
      };
    const block = parsed.value;
    const failed = [];
    const withheld = [];
    let recomputed = "";
    try {
      recomputed = await composedDigest(raw);
    } catch {
      recomputed = "";
    }
    const composedDigestResult = {
      declared: block.digest,
      recomputed,
      matches: recomputed !== "" && recomputed === block.digest
    };
    if (!composedDigestResult.matches)
      failed.push("composed_digest_mismatch");
    const missing = new Set;
    const declared = new Set(block.members.map((m) => m.id));
    const closureFindings = [];
    for (const id of block.missing) {
      if (missing.has(id))
        closureFindings.push(`missing_duplicate:${id}`);
      missing.add(id);
      if (!declared.has(id))
        closureFindings.push(`missing_names_undeclared_member:${id}`);
    }
    const byId = new Map;
    const checkpoints = new Map;
    const views = new Map;
    const members = [];
    for (const m of block.members) {
      byId.set(m.id, m);
      const result = await verifyMember(m, missing.has(m.id), verifyMemberBundle, checkpoints, options);
      members.push(result.member);
      const view = result.member.history;
      if (view?.key !== undefined && view.time !== undefined)
        views.set(m.id, {
          key: view.key,
          at: parseRecordTime(view.time) ?? 0n,
          time: view.time
        });
      closureFindings.push(...result.closure);
      failed.push(...result.failed);
      withheld.push(...result.withheld);
    }
    let compositionClosure;
    const closureMissing = sortedUnique(block.missing);
    if (closureFindings.length > 0) {
      compositionClosure = {
        status: "fail",
        findings: closureFindings,
        missing: closureMissing
      };
      failed.push("composition_closure_fail");
    } else if (block.missing.length > 0) {
      compositionClosure = {
        status: "withheld",
        findings: ["declared_incomplete"],
        missing: closureMissing
      };
      withheld.push("declared_incomplete");
    } else
      compositionClosure = { status: "pass", findings: [], missing: [] };
    const observers = new Map(block.observers.map((o) => [o.id, o]));
    const joins = [];
    const corroborations = [];
    for (const j of block.joins) {
      const { derived, differences, keys } = await derivedState(j, byId, missing, checkpoints, views, options);
      const times = historyTimes(j, byId, views);
      const sources = await keySources(j, byId, views, checkpoints, options.candidateKeys ?? []);
      const result = derived === undefined ? "not_derivable" : derived === j.state ? "derived_matches" : "join_state_mismatch";
      joins.push({
        members: j.members,
        basis: j.basis,
        declared: j.state,
        ...derived === undefined ? {} : { derived },
        result,
        differences,
        ...keys === undefined ? {} : { keys },
        ...sources === undefined ? {} : { keySources: sources },
        ...times === undefined ? {} : { historyTimes: times }
      });
      const pair = `${j.members[0]},${j.members[1]}`;
      if (result === "join_state_mismatch")
        failed.push(`join_state_mismatch:${pair}`);
      else if (result === "not_derivable")
        withheld.push(`join_not_derivable:${pair}`);
      corroborations.push(await corroboration(j, derived, byId, observers, options.candidateKeys ?? []));
    }
    const status = failed.length > 0 ? "fail" : withheld.length > 0 ? "withheld" : "pass";
    return {
      status,
      malformed: false,
      findings: status === "fail" ? [...failed, ...withheld] : withheld,
      composedDigest: composedDigestResult,
      members,
      observers: block.observers,
      compositionClosure,
      joins,
      corroboration: corroborations
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/contract-report.js
  var CONTRACT_REPORT_KIND = "contract-report/v1";
  function readContractReport(bundle) {
    if (bundle === null || typeof bundle !== "object" || Array.isArray(bundle))
      return false;
    const extensions = bundle.extensions;
    if (extensions === null || typeof extensions !== "object" || Array.isArray(extensions) || !Object.hasOwn(extensions, CONTRACT_REPORT_KIND))
      return false;
    const block = extensions[CONTRACT_REPORT_KIND];
    return block !== null && typeof block === "object" && !Array.isArray(block) && Object.keys(block).length === 0;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/presentation.js
  function object5(value) {
    return value !== null && typeof value === "object" && !Array.isArray(value) ? value : undefined;
  }
  var dataImageUrl = /^data:image\//u;
  function readPresentationBlock(bundle) {
    const top = object5(bundle);
    const extensions = object5(top?.extensions);
    const block = object5(extensions?.["presentation/v1"]);
    if (block === undefined)
      return;
    const name = typeof block.producer_display_name === "string" ? block.producer_display_name : undefined;
    const logo = typeof block.logo_data_url === "string" && dataImageUrl.test(block.logo_data_url) ? block.logo_data_url : undefined;
    const title = typeof block.title === "string" ? block.title : undefined;
    if (name === undefined && logo === undefined && title === undefined)
      return;
    return {
      ...name === undefined ? {} : { producerDisplayName: name },
      ...logo === undefined ? {} : { logoDataUrl: logo },
      ...title === undefined ? {} : { title }
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/extension-interpreters.js
  var BOOK_PAYLOADS_EXTENSION = "evidencebook/payloads";
  var AGENT_INPUT_ORIGINALS_EXTENSION = "capsulectl/agent-input-originals/v1";
  var object6 = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  var INTERPRETERS = Object.freeze({
    "presentation/v1": {
      id: "presentation-header",
      accepts: (bundle) => readPresentationBlock(bundle) !== undefined
    },
    [PRODUCER_KEY_V1]: {
      id: "countersignature-stamp",
      accepts: (bundle) => declaredProducerKeys(bundle).length > 0
    },
    [CONTRACT_REPORT_KIND]: {
      id: "contract-report",
      accepts: readContractReport
    },
    [COMPOSED_KIND]: {
      id: "aac.builtin.composed/v0",
      accepts: (bundle) => object6(bundle) && object6(bundle.extensions) && composedBlockProblem(bundle.extensions[COMPOSED_KIND]) === undefined
    },
    [BOOK_PAYLOADS_EXTENSION]: {
      id: "result-root",
      accepts: (bundle) => object6(bundle) && object6(bundle.extensions) && object6(bundle.extensions[BOOK_PAYLOADS_EXTENSION])
    },
    [AGENT_INPUT_ORIGINALS_EXTENSION]: {
      id: "result-root",
      accepts: (bundle) => object6(bundle) && object6(bundle.extensions) && object6(bundle.extensions[AGENT_INPUT_ORIGINALS_EXTENSION])
    }
  });
  function extensionInterpreter(kind, bundle) {
    const interpreter = Object.hasOwn(INTERPRETERS, kind) ? INTERPRETERS[kind] : undefined;
    return interpreter !== undefined && interpreter.accepts(bundle) ? interpreter.id : undefined;
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/category-coverage.js
  var CATEGORY_STATUSES = [
    "AVAILABLE",
    "PARTIAL",
    "WITHHELD",
    "DELETED",
    "ABSENT",
    "UNDISCLOSED"
  ];
  var CATEGORY_COVERAGE_GATING = [
    "category_coverage_form",
    "category_coverage_signature",
    "category_coverage_consistency"
  ];
  var object7 = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && !(value instanceof JsonNumber);
  var HEX1282 = /^[0-9a-f]{128}$/u;
  var ABSOLUTE_URI = /^[A-Za-z][A-Za-z0-9+.-]*:(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})*$/u;
  var PRIVATE_SET = "x-";
  var CONTRADICTED_BY_A_RECORD = ["ABSENT", "WITHHELD"];
  function categoryCoverageSigningInput(member, root) {
    const unsigned = {};
    for (const [name, value] of Object.entries(member))
      if (name !== "signature")
        Object.defineProperty(unsigned, name, {
          value,
          enumerable: true,
          writable: true,
          configurable: true
        });
    return jcs({ category_coverage: unsigned, root });
  }
  function wellFormed2(member) {
    if (!object7(member))
      return false;
    if (typeof member.set !== "string" || member.set === "")
      return false;
    const categories = member.categories;
    if (!object7(categories) || Object.keys(categories).length === 0)
      return false;
    for (const [name, entry] of Object.entries(categories)) {
      if (name === "" || !object7(entry) || !CATEGORY_STATUSES.includes(entry.status))
        return false;
      const hasUri = Object.hasOwn(entry, "policy_uri");
      if (hasUri && !(typeof entry.policy_uri === "string" && ABSOLUTE_URI.test(entry.policy_uri)))
        return false;
      if (entry.status === "UNDISCLOSED" && !hasUri)
        return false;
    }
    if (Object.hasOwn(member, "request_digest") && !isHex64(member.request_digest))
      return false;
    const hasSigner = Object.hasOwn(member, "signer");
    if (hasSigner !== Object.hasOwn(member, "signature"))
      return false;
    if (hasSigner) {
      const signer = member.signer;
      if (!object7(signer) || !isHex64(signer.key_id))
        return false;
      if (typeof member.signature !== "string" || !HEX1282.test(member.signature))
        return false;
    }
    return true;
  }
  async function signature(member, root) {
    if (!Object.hasOwn(member, "signature"))
      return "NOT_PRESENT";
    let signingInput;
    try {
      signingInput = categoryCoverageSigningInput(member, root);
    } catch {
      return "FAIL";
    }
    const key = hexToBytes(member.signer.key_id);
    const sig = hexToBytes(member.signature);
    if (!strictEd25519(key, sig))
      return "FAIL";
    if (!await probeEd25519())
      return "NOT_CHECKED";
    try {
      return await verifyEd25519Strict(key, sig, signingInput) ? "PASS" : "FAIL";
    } catch {
      return "FAIL";
    }
  }
  function setRegistered(member, categorySets) {
    const set = member.set;
    if (set.startsWith(PRIVATE_SET))
      return "NOT_PRESENT";
    const known = categorySets && Object.hasOwn(categorySets, set) ? categorySets[set] : undefined;
    if (known === undefined || known === null)
      return "INCONCLUSIVE";
    return Object.keys(member.categories).every((name) => known.includes(name)) ? "PASS" : "FAIL";
  }
  async function request(member, octets) {
    if (octets === null || octets === undefined)
      return "NOT_CHECKED";
    if (Object.hasOwn(member, "request_digest") && member.request_digest !== await sha256Hex(octets))
      return "FAIL";
    let parsed;
    try {
      if (octets[0] === 239 && octets[1] === 187 && octets[2] === 191)
        return "NOT_CHECKED";
      parsed = decodeStrictJson(octets);
    } catch {
      return "NOT_CHECKED";
    }
    if (!object7(parsed))
      return "NOT_CHECKED";
    if (!Object.hasOwn(parsed, "categories"))
      return "NOT_PRESENT";
    const asked = parsed.categories;
    const names = object7(asked) ? asked.names : undefined;
    if (!object7(asked) || typeof asked.set !== "string" || !Array.isArray(names) || names.length === 0 || !names.every((name) => typeof name === "string") || new Set(names).size !== names.length)
      return "NOT_CHECKED";
    if (asked.set !== member.set)
      return "FAIL";
    const categories = member.categories;
    return names.every((name) => Object.hasOwn(categories, name)) ? "PASS" : "FAIL";
  }
  function consistency(member, recordIds, recordCategories) {
    if (recordCategories === null || recordCategories === undefined || recordIds.some((id) => !Object.hasOwn(recordCategories, id)))
      return "NOT_CHECKED";
    const carried = new Set(recordIds.map((id) => recordCategories[id]));
    return Object.entries(member.categories).some(([name, entry]) => CONTRADICTED_BY_A_RECORD.includes(entry.status) && carried.has(name)) ? "FAIL" : "PASS";
  }
  async function checkCategoryCoverage(bundle, inputs = {}) {
    if (!Object.hasOwn(bundle, "category_coverage"))
      return null;
    const member = bundle.category_coverage;
    if (!wellFormed2(member))
      return {
        category_coverage_form: "FAIL",
        category_coverage_signature: "NOT_CHECKED",
        category_coverage_set_registered: "NOT_CHECKED",
        category_coverage_request: "NOT_CHECKED",
        category_coverage_consistency: "NOT_CHECKED"
      };
    const records = Array.isArray(bundle.records) ? bundle.records : [];
    const recordIds = records.filter(object7).map((record) => record.capsule_id).filter((id) => typeof id === "string");
    return {
      category_coverage_form: "PASS",
      category_coverage_signature: await signature(member, Object.hasOwn(bundle, "root") ? bundle.root : null),
      category_coverage_set_registered: setRegistered(member, inputs.categorySets),
      category_coverage_request: await request(member, inputs.categoryRequest),
      category_coverage_consistency: consistency(member, recordIds, inputs.recordCategories)
    };
  }
  function categoryCoverageFails(result) {
    return result !== null && CATEGORY_COVERAGE_GATING.some((name) => result[name] === "FAIL");
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/parent-witness.js
  init_browser();

  // node_modules/@action-state-group/agent-action-capsule/dist/spki.js
  var hex4 = (value) => Uint8Array.from(value.match(/../gu), (byte) => Number.parseInt(byte, 16));
  var equal = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);
  var big = (bytes2) => bytes2.reduce((value, byte) => value << 8n | BigInt(byte), 0n);
  var ED25519_ALGORITHM2 = hex4("06032b6570");
  var P256_ALGORITHM2 = hex4("06072a8648ce3d020106082a8648ce3d030107");
  var P2 = 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n;
  var B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
  function modPow2(base, exponent) {
    let result = 1n;
    base %= P2;
    while (exponent > 0n) {
      if (exponent & 1n)
        result = result * base % P2;
      base = base * base % P2;
      exponent >>= 1n;
    }
    return result;
  }
  function onP256(point) {
    const rhs = (x) => ((x * x * x - 3n * x + B) % P2 + P2) % P2;
    if (point[0] === 4 && point.length === 65) {
      const x = big(point.subarray(1, 33)), y = big(point.subarray(33));
      return x < P2 && y < P2 && y * y % P2 === rhs(x);
    }
    if ((point[0] === 2 || point[0] === 3) && point.length === 33) {
      const x = big(point.subarray(1));
      if (x >= P2)
        return false;
      const value = rhs(x);
      return value === 0n || modPow2(value, (P2 - 1n) / 2n) === 1n;
    }
    return false;
  }
  function element(der, at) {
    const tag = der[at], first = der[at + 1];
    if (tag === undefined || first === undefined)
      return;
    let length = first, start = at + 2;
    if (first & 128) {
      const width = first & 127;
      if (width === 0 || width > 3 || der[start] === 0)
        return;
      length = 0;
      for (let i = 0;i < width; i += 1)
        length = length * 256 + (der[start + i] ?? 0);
      if (length < 128)
        return;
      start += width;
    }
    const end = start + length;
    return end <= der.length ? { tag, body: der.subarray(start, end), end } : undefined;
  }
  function directoryKeyCounts(der) {
    const outer = element(der, 0);
    if (outer?.tag !== 48 || outer.end !== der.length)
      return false;
    const algorithm = element(outer.body, 0);
    if (algorithm?.tag !== 48)
      return false;
    const key = element(outer.body, algorithm.end);
    if (key?.tag !== 3 || key.end !== outer.body.length || key.body[0] !== 0)
      return false;
    const bits = key.body.subarray(1);
    if (equal(algorithm.body, ED25519_ALGORITHM2))
      return bits.length === 32;
    return equal(algorithm.body, P256_ALGORITHM2) && onP256(bits);
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/witness.js
  var BINDING_CLL = "cll";
  var BINDING_REKOR = "rekor";
  var BINDING_SCRAPI = "scrapi";
  var GRADE_OBSERVED_ONLY = "observed-only";
  var GRADE_MMR_VERIFIED = "mmr-verified";
  var GRADES = new Map([
    [GRADE_OBSERVED_ONLY, GRADE_OBSERVED_ONLY],
    ["countersigned-observed", GRADE_OBSERVED_ONLY],
    [GRADE_MMR_VERIFIED, GRADE_MMR_VERIFIED]
  ]);
  var CWT_IAT = 6n;
  var MAX_IAT = 2n ** 53n - 1n;
  var RECORD_FIELDS = [
    "ts_url",
    "entry_hash",
    "receipt_b64",
    "leaf_index",
    "tree_size"
  ];
  var object8 = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  function bindingOf(url) {
    const separator = url.indexOf("://");
    const scheme = separator < 0 ? "" : url.slice(0, separator).toLowerCase();
    if (scheme.startsWith(`${BINDING_REKOR}+`))
      return BINDING_REKOR;
    if (scheme.startsWith(`${BINDING_SCRAPI}+`))
      return BINDING_SCRAPI;
    return BINDING_CLL;
  }
  function endpointOf(url) {
    const base = bindingOf(url) === BINDING_CLL ? url : url.slice(url.indexOf("+") + 1);
    return base.replace(/\/+$/u, "");
  }
  function witnessRowFor(directory, tsUrl) {
    const rows = object8(directory) ? directory.witnesses : directory;
    if (!Array.isArray(rows))
      return;
    const binding = bindingOf(tsUrl), endpoint = endpointOf(tsUrl);
    return rows.find((row) => object8(row) && (Object.hasOwn(row, "binding") ? row.binding : BINDING_CLL) === binding && endpointMatches(Object.hasOwn(row, "endpoint") ? row.endpoint : "", endpoint));
  }
  var endpointMatches = (value, endpoint) => typeof value === "string" && value.replace(/\/+$/u, "") === endpoint;
  function base64Canonical(value) {
    if (typeof value !== "string" || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/u.test(value))
      throw new TypeError("not canonical base64");
    const raw = Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
    if (btoa(latin1(raw)) !== value)
      throw new TypeError("non-canonical base64");
    return raw;
  }
  var ED25519_SPKI_PREFIX = hexToBytes("302a300506032b6570032100");
  var ed25519Spki = (raw) => concat(ED25519_SPKI_PREFIX, raw);
  var hex5 = (bytes2) => Array.from(bytes2, (byte) => byte.toString(16).padStart(2, "0")).join("");
  function fromHex(value) {
    if (typeof value !== "string" || !/^(?:\s*[0-9A-Fa-f]{2})*\s*$/u.test(value))
      throw new TypeError("not hex");
    return Uint8Array.from(value.match(/[0-9A-Fa-f]{2}/gu) ?? [], (pair) => Number.parseInt(pair, 16));
  }
  function pyIterate(value) {
    if (Array.isArray(value))
      return value;
    if (typeof value === "string")
      return [...value];
    if (object8(value))
      return Object.keys(value);
    if (value === null || value === undefined || value === false || value === 0)
      return [];
    throw new TypeError("not iterable");
  }
  async function witnessRowKeys(row) {
    const publicKeys = Object.hasOwn(row, "public_keys") ? row.public_keys : [], keyIds = Object.hasOwn(row, "key_ids") ? row.key_ids : [];
    if (!Array.isArray(publicKeys) || !Array.isArray(keyIds))
      throw new TypeError("key_ids and public_keys must be lists");
    const byId = new Map;
    for (const encoded of publicKeys) {
      let der;
      try {
        der = base64Canonical(encoded);
      } catch {
        continue;
      }
      if (!directoryKeyCounts(der))
        continue;
      byId.set(await sha256Hex(der), der);
      if (der.length === 44 && der.subarray(0, 12).every((b, i) => b === ED25519_SPKI_PREFIX[i]))
        byId.set(hex5(der.subarray(12)), der);
    }
    const keys = [];
    for (const keyId of keyIds) {
      if (typeof keyId !== "string" || !/^[0-9a-f]{64}$/u.test(keyId))
        throw new TypeError("a key id is not 64 lowercase hex characters");
      const der = byId.get(keyId);
      if (der !== undefined)
        keys.push(der);
      else if (row.binding === BINDING_REKOR)
        throw new TypeError("rekor row: no public key for its log ID");
      else
        keys.push(ed25519Spki(fromHex(keyId)));
    }
    return keys;
  }
  async function checkpointDigest(signed) {
    const body = {
      v: 1,
      kind: "mmr_checkpoint",
      log_id: signed.log_id,
      mmr_size: signed.mmr_size,
      root: signed.root,
      prev_size: signed.prev_size,
      prev_root: signed.prev_root,
      key_id: signed.key_id,
      timestamp: signed.timestamp
    };
    const text = `{${Object.keys(body).sort().map((key) => `${JSON.stringify(key)}:${JSON.stringify(body[key])}`).join(",")}}`.replace(/[\u007f-￿]/g, (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`);
    return sha256Hex(new TextEncoder().encode(text));
  }
  var failed = (reason) => ({ ok: false, reason });
  var notChecked = (reason) => ({
    ok: false,
    reason: `not checked: ${reason}`,
    notChecked: true
  });
  var fromCoseResult = (result) => result.unavailable ? notChecked(result.reason) : failed(result.reason);
  function gradeOf(label) {
    return typeof label === "string" ? GRADES.get(label) ?? null : null;
  }
  function registrationTimeOf(headers) {
    const none = (reason) => ({
      registrationTime: null,
      registrationTimeReason: reason
    });
    if (!headers.has(HDR_CWT_CLAIMS))
      return none("iat_absent");
    const claims = headers.get(HDR_CWT_CLAIMS);
    if (!(claims instanceof CborMap))
      return none("iat_invalid");
    if (!claims.has(CWT_IAT))
      return none("iat_absent");
    const iat = claims.get(CWT_IAT);
    if (typeof iat !== "bigint" || iat < 0n || iat > MAX_IAT)
      return none("iat_invalid");
    return { registrationTime: Number(iat), registrationTimeReason: null };
  }
  async function verifyCll(signed, record, key) {
    const expected = await sha256Hex(hexToBytes(await checkpointDigest(signed)));
    if (record.entry_hash !== expected)
      return failed("entry_hash is not this checkpoint's digest");
    let receipt;
    try {
      receipt = base64Canonical(record.receipt_b64);
    } catch {
      return failed("receipt_b64 is not canonical base64");
    }
    const result = await verifyCoseReceipt(receipt, hexToBytes(expected), key);
    if (!result.ok)
      return fromCoseResult(result);
    const label = result.protectedHeaders.get(HDR_GRADE);
    return {
      ok: true,
      reason: "ok",
      grade: gradeOf(label),
      ...registrationTimeOf(result.protectedHeaders)
    };
  }
  async function verifyScrapiReceipt(receipt, options) {
    if (options.servicePublicKeySpki === undefined)
      return notChecked("no key pinned for this service");
    try {
      const leaf = hexToBytes(await sha256Hex(options.checkpointCose));
      const result = await verifyCoseReceipt(receipt, leaf, options.servicePublicKeySpki);
      if (!result.ok)
        return fromCoseResult(result);
      const label = result.protectedHeaders.get(HDR_GRADE);
      return {
        ok: true,
        reason: "ok",
        grade: gradeOf(label) ?? GRADE_OBSERVED_ONLY,
        ...registrationTimeOf(result.protectedHeaders)
      };
    } catch (error) {
      return failed(`unreadable receipt: ${String(error)}`);
    }
  }
  var latin1 = (bytes2) => Array.from(bytes2, (byte) => String.fromCharCode(byte)).join("");
  var pyStrip = (text) => text.replace(/^[ \t\n\r\v\f]+|[ \t\n\r\v\f]+$/gu, "");
  function jsonInteger(value) {
    if (value instanceof JsonNumber)
      return /^-?(?:0|[1-9][0-9]*)$/u.test(value.raw) ? BigInt(value.raw).toString() : undefined;
    return typeof value === "number" && Number.isSafeInteger(value) ? String(value) : undefined;
  }
  function p1363(der) {
    const malformed = () => new TypeError("malformed ECDSA signature");
    const integer2 = (at) => {
      const length = der[at + 1];
      if (der[at] !== 2 || length === undefined || length > 33 || length < 1)
        throw malformed();
      let value = der.subarray(at + 2, at + 2 + length);
      if (value.length !== length)
        throw malformed();
      if (value[0] & 128)
        throw malformed();
      if (value.length > 1 && value[0] === 0 && !(value[1] & 128))
        throw malformed();
      if (value.length === 33) {
        if (value[0] !== 0)
          throw malformed();
        value = value.subarray(1);
      }
      if (value.every((byte) => byte === 0))
        throw malformed();
      const out = new Uint8Array(32);
      out.set(value, 32 - value.length);
      return [out, at + 2 + length];
    };
    if (der[0] !== 48 || der[1] !== der.length - 2)
      throw new TypeError("malformed ECDSA signature");
    const [r, next] = integer2(2);
    const [s, end] = integer2(next);
    if (end !== der.length)
      throw new TypeError("malformed ECDSA signature");
    return concat(r, s);
  }
  function ed25519Pem(raw) {
    const body = btoa(latin1(ed25519Spki(raw)));
    return `-----BEGIN PUBLIC KEY-----
${body}
-----END PUBLIC KEY-----`;
  }
  async function verifyRekorReceipt(receipt, options) {
    const { checkpointCose: cose, rekorPublicKeySpki: key } = options;
    const fail = failed;
    const subtle = globalThis.crypto?.subtle;
    if (subtle === undefined)
      return notChecked("WebCrypto is unavailable");
    if (spkiKeyType(key) !== "p256")
      return fail("the Rekor key is not an ECDSA P-256 key");
    let rekorKey;
    try {
      rekorKey = await subtle.importKey("spki", key, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    } catch {
      return fail("the Rekor key is not an ECDSA P-256 key");
    }
    try {
      if (!object8(receipt))
        return fail("receipt is not an object");
      if (receipt.logID !== await sha256Hex(key))
        return fail("logID is not the pinned Rekor key");
      const verification = receipt.verification;
      const timestamp = object8(verification) ? verification.signedEntryTimestamp : undefined;
      if (!timestamp)
        return fail("no signedEntryTimestamp");
      const integratedTime = jsonInteger(receipt.integratedTime), logIndex = jsonInteger(receipt.logIndex);
      if (integratedTime === undefined || logIndex === undefined)
        return fail("integratedTime and logIndex must be JSON integers");
      if (typeof receipt.body !== "string")
        return fail("body must be a string");
      const signed = new TextEncoder().encode(`{"body":${JSON.stringify(receipt.body)},"integratedTime":${integratedTime},"logID":${JSON.stringify(receipt.logID)},"logIndex":${logIndex}}`);
      if (!await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, rekorKey, p1363(base64Canonical(timestamp)), signed))
        return fail("signedEntryTimestamp does not verify under the Rekor key");
      const entry = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(base64Canonical(receipt.body)));
      if (nestedTooDeep(entry))
        return fail("unreadable receipt: body nested too deeply");
      if (!object8(entry) || entry.kind !== "dsse")
        return fail("entry kind is not dsse");
      const spec2 = entry.spec || {};
      if (!object8(spec2))
        return fail("entry spec is not an object");
      const payloadHash = spec2.payloadHash || {};
      if (!object8(payloadHash) || payloadHash.algorithm !== "sha256" || payloadHash.value !== await sha256Hex(cose))
        return fail("entry payloadHash is not this checkpoint's bytes");
      const verifiers = new Set;
      for (const signature2 of pyIterate(spec2.signatures)) {
        if (!object8(signature2))
          return fail("entry signature is not an object");
        const verifier = Object.hasOwn(signature2, "verifier") ? signature2.verifier : "";
        verifiers.add(pyStrip(latin1(base64Canonical(verifier)).replaceAll("\r", "")));
      }
      const raw = fromHex(options.checkpointKeyId);
      if (raw.length !== 32)
        return fail("checkpoint key is not Ed25519");
      const expected = ed25519Pem(raw);
      if (verifiers.size !== 1 || !verifiers.has(expected))
        return fail("entry is not signed by the checkpoint's key");
      return {
        ok: true,
        reason: "ok",
        grade: GRADE_OBSERVED_ONLY,
        registrationTime: null,
        registrationTimeReason: "binding_without_iat"
      };
    } catch (error) {
      return fail(`unreadable receipt: ${String(error)}`);
    }
  }
  async function verifyReceipt(signed, record, key, checkpointCose) {
    if (typeof record.ts_url !== "string")
      return failed("ts_url is not a string");
    const binding = bindingOf(record.ts_url);
    if (binding === BINDING_CLL)
      return verifyCll(signed, record, key);
    if (checkpointCose === undefined)
      return notChecked("checkpoint COSE statement not available");
    let receipt;
    try {
      receipt = base64Canonical(record.receipt_b64);
    } catch (error) {
      return failed(`unreadable receipt: ${String(error)}`);
    }
    if (binding === BINDING_SCRAPI)
      return verifyScrapiReceipt(receipt, {
        checkpointCose,
        servicePublicKeySpki: key
      });
    let entry;
    try {
      entry = decodeStrictJson(receipt, { lastDuplicateWins: true });
    } catch (error) {
      return failed(`unreadable receipt: ${String(error)}`);
    }
    return verifyRekorReceipt(entry, {
      checkpointCose,
      checkpointKeyId: signed.key_id,
      rekorPublicKeySpki: key
    });
  }
  var isRecord = (entry) => {
    if (!object8(entry) || !RECORD_FIELDS.every((name) => Object.hasOwn(entry, name)))
      return false;
    if (!["ts_url", "entry_hash", "receipt_b64"].every((name) => typeof entry[name] === "string" && entry[name] !== ""))
      return false;
    try {
      base64Canonical(entry.receipt_b64);
    } catch {
      return false;
    }
    return true;
  };
  async function verifyWitnessReceipts(receipts, signed, cose, directory) {
    if (!Array.isArray(receipts) || receipts.length === 0)
      return {
        status: "withheld",
        findings: ["witness_receipt_absent"],
        receipts: []
      };
    if (signed === undefined || cose === undefined)
      return {
        status: "withheld",
        findings: ["checkpoint_unverified"],
        receipts: []
      };
    const findings = receipts.flatMap((entry, index) => isRecord(entry) ? [] : [`witness_receipt_malformed:${index}`]);
    const malformed = findings.length > 0;
    const results = [];
    for (const record of receipts) {
      if (!isRecord(record))
        continue;
      const tsUrl = record.ts_url;
      const row = witnessRowFor(directory, tsUrl);
      let outcome, withheld, keyId = null;
      if (record.is_stub === true)
        withheld = "stub receipt (never reached a witness)";
      else if (row === undefined)
        withheld = "not checked: no directory row for this witness";
      else {
        let keys = [];
        try {
          keys = await witnessRowKeys(row);
        } catch (error) {
          withheld = `not checked: unusable key in directory row (${String(error)})`;
        }
        for (const [index, key] of keys.entries()) {
          outcome = await verifyReceipt(signed, record, key, cose);
          if (outcome.ok) {
            keyId = row.key_ids[index];
            break;
          }
        }
        if (outcome !== undefined && !outcome.ok && outcome.notChecked) {
          withheld = outcome.reason;
          outcome = undefined;
        }
        if (outcome === undefined)
          withheld ??= "not checked: no key in the directory row for this witness";
      }
      const binding = bindingOf(tsUrl);
      if (outcome?.ok) {
        results.push({
          tsUrl,
          binding,
          status: "pass",
          reason: outcome.reason,
          grade: outcome.grade,
          keyId,
          registrationTime: outcome.registrationTime,
          registrationTimeReason: outcome.registrationTimeReason
        });
      } else if (outcome === undefined) {
        findings.push(`witness_unverified:${tsUrl}`);
        results.push({
          tsUrl,
          binding,
          status: "withheld",
          reason: withheld ?? "not checked",
          grade: null,
          keyId: null,
          registrationTime: null,
          registrationTimeReason: "receipt_not_passed"
        });
      } else {
        findings.push(`witness_receipt_invalid:${tsUrl}`);
        results.push({
          tsUrl,
          binding,
          status: "fail",
          reason: outcome.reason,
          grade: null,
          keyId: null,
          registrationTime: null,
          registrationTimeReason: "receipt_not_passed"
        });
      }
    }
    const statuses = new Set(results.map((result) => result.status));
    return {
      status: malformed || statuses.has("fail") ? "fail" : statuses.has("pass") ? "pass" : "withheld",
      findings,
      receipts: results
    };
  }
  var MAX_ANCHOR_RECEIPT_OCTETS = 10 * 1024 * 1024;
  var MAX_ANCHOR_TREE_SIZE = 1n << 62n;
  var PRIVATE_LABEL = -65536n;

  // node_modules/@action-state-group/agent-action-capsule/dist/parent-witness.js
  var PARENT_LOG_WITNESS_KIND = "parent-log-witness/v1";
  var PARENT_WITNESS_MAX_PATH = 32;
  var failed2 = (finding) => ({
    status: "fail",
    findings: [finding],
    extent: null,
    receipts: []
  });
  async function digest(...parts) {
    const joined = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let offset = 0;
    for (const part of parts) {
      joined.set(part, offset);
      offset += part.length;
    }
    return hex2(await sha256Hex(joined));
  }
  async function treeLeaf(logId, size, checkpointCose, salt) {
    return digest(Uint8Array.of(0), jcs({
      checkpoint_sha256: await sha256Hex(checkpointCose),
      log_id: logId,
      salt,
      size
    }));
  }
  async function treeRoot(leaf, index, path2) {
    let h = leaf;
    for (const [level, sibling] of path2.entries())
      h = Math.floor(index / 2 ** level) % 2 === 0 ? await digest(Uint8Array.of(1), h, sibling) : await digest(Uint8Array.of(1), sibling, h);
    return h;
  }
  async function signedCheckpoint(stated) {
    const checkpoint = object2(stated) ? stated.checkpoint : undefined;
    const cose = decodeCose(object2(checkpoint) ? checkpoint.cose : undefined);
    if (cose === undefined)
      return "malformed";
    const signed = await signedCheckpointFields(cose);
    return signed === undefined ? "invalid" : { signed, cose };
  }
  async function verifyParentLogWitness(block, signed, cose, directory) {
    if (signed === undefined || cose === undefined)
      return {
        status: "withheld",
        findings: ["checkpoint_unverified"],
        extent: null,
        receipts: []
      };
    if (!object2(block))
      return failed2("parent_witness_malformed");
    let covered = signed, coveredCose = cose;
    if (Object.hasOwn(block, "earlier")) {
      const earlier = block.earlier;
      const prior = await signedCheckpoint(earlier);
      if (prior === "malformed")
        return failed2("parent_witness_earlier_checkpoint_malformed");
      if (prior === "invalid")
        return failed2("parent_witness_earlier_checkpoint_signature_invalid");
      if (prior.signed.key_id !== signed.key_id || prior.signed.log_id !== signed.log_id || prior.signed.mmr_size >= signed.mmr_size)
        return failed2("parent_witness_earlier_checkpoint_not_this_log");
      const proof = consistencyProof2(earlier.consistency_proof);
      if (proof === undefined || proof.oldSize !== BigInt(prior.signed.mmr_size) || proof.newSize !== BigInt(signed.mmr_size) || !await verifyConsistency2(hex2(prior.signed.root), hex2(signed.root), proof))
        return failed2("parent_witness_earlier_checkpoint_not_a_prefix");
      covered = prior.signed;
      coveredCose = prior.cose;
    }
    const { log_id: logId, size } = block;
    if (typeof logId !== "string" || logId !== covered.log_id || !uint(size) || size !== covered.mmr_size)
      return failed2("parent_witness_leaf_does_not_name_this_checkpoint");
    const path2 = block.path;
    if (!Array.isArray(path2) || path2.length > PARENT_WITNESS_MAX_PATH || !path2.every(isHex64))
      return failed2("parent_witness_path_malformed");
    const { salt, index } = block;
    if (typeof salt !== "string" || salt === "" || !uint(index) || index >= 2 ** path2.length)
      return failed2("parent_witness_leaf_malformed");
    let leaf;
    try {
      leaf = await treeLeaf(logId, size, coveredCose, salt);
    } catch {
      return failed2("parent_witness_leaf_malformed");
    }
    const root = await treeRoot(leaf, index, path2.map(hex2));
    const parent2 = block.parent;
    const parentCheckpoint = await signedCheckpoint(parent2);
    if (parentCheckpoint === "malformed")
      return failed2("parent_witness_parent_checkpoint_malformed");
    if (parentCheckpoint === "invalid")
      return failed2("parent_witness_parent_checkpoint_signature_invalid");
    const parentSigned = parentCheckpoint.signed;
    if (parentSigned.key_id !== signed.key_id)
      return failed2("parent_witness_parent_signer_differs");
    const stated = parent2;
    if (typeof stated.log_id !== "string" || stated.log_id !== parentSigned.log_id)
      return failed2("parent_witness_parent_log_id_mismatch");
    const entryIndex = stated.entry_index;
    const inclusion = parseProof(stated.inclusion_proof);
    if (!uint(entryIndex) || inclusion === undefined || inclusion.size !== parentSigned.mmr_size || inclusion.leaf_index !== entryIndex || !await verifyProof(hex2(parentSigned.root), Array.from(root, (byte) => byte.toString(16).padStart(2, "0")).join(""), inclusion, entryIndex))
      return failed2("parent_witness_entry_not_included");
    const { status, findings, receipts } = await verifyWitnessReceipts(stated.witnesses, parentSigned, parentCheckpoint.cose, directory);
    const entries = leafCount(BigInt(covered.mmr_size)), of = leafCount(BigInt(signed.mmr_size));
    return {
      status,
      findings,
      extent: status === "pass" && entries !== undefined && of !== undefined ? { entries: Number(entries), of: Number(of) } : null,
      receipts
    };
  }

  // node_modules/@action-state-group/agent-action-capsule/dist/bundle.js
  class Ed25519UnavailableError extends Error {
    constructor() {
      super("strict Bundle verification needs Ed25519, which this runtime lacks");
      this.name = "Ed25519UnavailableError";
    }
  }
  var pass = () => ({ status: "pass", findings: [] });
  var fail = (...findings) => ({
    status: "fail",
    findings
  });
  function encodeFragment(bundle) {
    return encodeBase64Url(jcs(bundle));
  }
  function decodeFragment(fragment) {
    if (!/^[A-Za-z0-9_-]*$/u.test(fragment))
      throw new TypeError("fragment base64url");
    try {
      return plainIntegers(decodeStrictJson(base64UrlDecode(fragment), { lastDuplicateWins: true }));
    } catch (error) {
      throw new TypeError("fragment UTF-8 JSON");
    }
  }
  function plainIntegers(value) {
    if (value instanceof JsonNumber) {
      if (!/^-?(?:0|[1-9]\d*)$/u.test(value.raw))
        return value;
      const number = Number(value.raw);
      return Number.isSafeInteger(number) ? number : value;
    }
    if (Array.isArray(value))
      return value.map(plainIntegers);
    if (value === null || typeof value !== "object")
      return value;
    const out = {};
    for (const [key, member] of Object.entries(value))
      setMember(out, key, plainIntegers(member));
    return out;
  }
  async function bundleDigest(bundle) {
    return sha256Hex(jcs(Object.fromEntries(Object.entries(bundle).filter(([key]) => key !== "countersignatures"))));
  }
  async function verifyBundle(bundle, given = {}) {
    const options = {
      ...given,
      candidateKeys: snapshotKeys(given.candidateKeys)
    };
    if (digestCapability() === "none")
      throw new Sha256UnavailableError;
    if (options.strict === true && !await probeEd25519())
      throw new Ed25519UnavailableError;
    const { plain, strict } = await verifyPlainAndStrict(bundle, options);
    return strict ?? plain;
  }
  async function verifyPlainAndStrict(bundle, options) {
    try {
      if (nestedTooDeep(bundle))
        throw new RangeError(`Bundle nests more than ${MAX_NESTING_DEPTH} levels`);
      const plain = await verifyPlain(bundle, options);
      return options.strict === true ? {
        plain,
        strict: await strict(plain, object2(bundle) ? bundle : undefined, options)
      } : { plain };
    } catch (error) {
      if (!(error instanceof RangeError))
        throw error;
      const plain = malformedBundle();
      return options.strict === true ? {
        plain,
        strict: {
          ...plain,
          strict: {
            verdict: "INVALID",
            kindOk: false,
            claims: [{ name: "records", ...fail("bundle_malformed") }],
            witnesses: null,
            records: [],
            checkpointAuthenticated: false,
            signerMatchesCheckpoint: null,
            parentWitness: null
          }
        }
      } : { plain };
    }
  }
  function malformedBundle() {
    const invalid = fail("bundle_malformed");
    return {
      graphClosure: invalid,
      intervalCoverage: invalid,
      perRecordMembership: invalid,
      disclosures: [],
      extensions: [],
      countersignatures: [],
      capsuleResults: {},
      categoryCoverage: null
    };
  }
  async function verifyPlain(bundle, options) {
    if (!object2(bundle))
      return malformedBundle();
    let digest2;
    try {
      digest2 = await bundleDigest(bundle);
    } catch {}
    const collected = await collectRecords(bundle.records);
    let graphClosure;
    let intervalCoverage;
    let perRecordMembership;
    let history;
    let emptyHistoryCheckpoint;
    if (emptyHistory(bundle)) {
      graphClosure = emptyHistoryForm(bundle);
      const noRecords = {
        status: "withheld",
        findings: ["no_records"]
      };
      [intervalCoverage, perRecordMembership] = [noRecords, noRecords];
      const signed = (await strictCheckpoint(object2(bundle.checkpoint) ? bundle.checkpoint : {}, object2(bundle.completeness_certificate) ? bundle.completeness_certificate : {})).signed;
      if (signed !== undefined)
        emptyHistoryCheckpoint = {
          keyId: signed.key_id,
          timestamp: signed.timestamp
        };
      if (graphClosure.status === "pass")
        history = { state: "none", since: signed?.timestamp ?? null };
    } else {
      graphClosure = graph(bundle, collected.records, collected.findings);
      [intervalCoverage, perRecordMembership] = await completeness(bundle, collected.records);
    }
    return {
      ...digest2 === undefined ? {} : { bundleDigest: digest2 },
      graphClosure,
      intervalCoverage,
      perRecordMembership,
      ...history === undefined ? {} : { history },
      ...emptyHistoryCheckpoint === undefined ? {} : { emptyHistoryCheckpoint },
      disclosures: await disclosures(Object.hasOwn(bundle, "disclosures") ? bundle.disclosures : {}, collected.records),
      extensions: await extensions(bundle, digest2 !== undefined, options),
      countersignatures: Array.isArray(bundle.countersignatures) ? bundle.countersignatures.map((value) => ({
        value,
        status: "unverified"
      })) : [],
      ...Object.hasOwn(bundle, "verification") ? {
        verification: {
          value: bundle.verification,
          status: "producer_self_report"
        }
      } : {},
      capsuleResults: collected.results,
      categoryCoverage: await checkCategoryCoverage(bundle, options)
    };
  }
  var SIGNED_CHECKPOINT_FIELDS = [
    "log_id",
    "mmr_size",
    "root",
    "key_id",
    "timestamp",
    "prev_size",
    "prev_root"
  ];
  var SELECTION_PRODUCER_SELECTED = "producer-selected";
  var SELECTION_NOT_CHECKABLE = "selection_not_checkable";
  var CERTIFICATE_MODE_UNSUPPORTED = "certificate_mode_unsupported";
  async function strict(plain, bundle, options) {
    if (bundle === undefined || bundle.bundle_kind !== "evidence-bundle/v2" || bundle.bundle_version !== "2")
      return {
        ...plain,
        strict: {
          verdict: "INVALID",
          kindOk: false,
          claims: [{ name: "records", ...fail("not_an_evidence_bundle_v2") }],
          witnesses: null,
          records: [],
          checkpointAuthenticated: false,
          signerMatchesCheckpoint: null,
          parentWitness: null
        }
      };
    const seqs = membershipSeqs(bundle);
    const records = [];
    const seen = new Set;
    for (const record of Array.isArray(bundle.records) ? bundle.records : []) {
      if (!object2(record))
        continue;
      const id = capsuleIdOf(record);
      const { verdict, messages } = await verifyRecordSignature(record, options.candidateKeys);
      const result = !seen.has(id) && Object.hasOwn(plain.capsuleResults, id) ? plain.capsuleResults[id] : undefined;
      seen.add(id);
      records.push({
        capsuleId: id,
        identityOk: result?.ok === true && result.capsuleId === id,
        signature: verdict,
        keyId: typeof record.key_id === "string" ? record.key_id : null,
        seq: seqs.get(id) ?? null,
        messages
      });
    }
    const identityFindings = records.filter((r) => !r.identityOk).map((r) => `record_identity_invalid:${r.capsuleId}`);
    const identity2 = records.length && !identityFindings.length ? pass() : records.length ? fail(...identityFindings) : fail("no_records");
    const invalidSignatures = records.filter((r) => r.signature === "invalid"), unclaimed = records.filter((r) => r.signature === "unclaimed"), unchecked = records.filter((r) => r.signature === "unchecked");
    const signatureFindings = [
      ...invalidSignatures.map((r) => `producer_signature_invalid:${r.capsuleId}`),
      ...unchecked.map((r) => `producer_signature_unchecked:${r.capsuleId}`),
      ...unclaimed.map((r) => `producer_signature_unclaimed:${r.capsuleId}`)
    ];
    const signatures2 = invalidSignatures.length || (unclaimed.length || unchecked.length) && options.requireSignature === true || !records.length ? fail(...signatureFindings) : {
      status: unclaimed.length || unchecked.length ? "withheld" : "pass",
      findings: signatureFindings
    };
    const stated = object2(bundle.checkpoint) ? bundle.checkpoint : {};
    const checkpoint = await strictCheckpoint(stated, object2(bundle.completeness_certificate) ? bundle.completeness_certificate : {});
    const authenticated = checkpoint.signed !== undefined;
    let { intervalCoverage, perRecordMembership } = plain;
    if (object2(bundle.completeness) && bundle.completeness.selection === SELECTION_PRODUCER_SELECTED) {
      intervalCoverage = {
        status: "withheld",
        findings: [SELECTION_NOT_CHECKABLE]
      };
      if (checkpoint.signed !== undefined)
        perRecordMembership = await selectedMembership(bundle, checkpoint.signed.root, checkpoint.signed.mmr_size, checkpoint.signed.log_id);
      else if (checkpoint.claim.status === "fail")
        perRecordMembership = object2(bundle.completeness_certificate) && "non_record_leaves" in bundle.completeness_certificate ? fail("completeness_certificate_invalid") : { status: "withheld", findings: ["checkpoint_unverified"] };
    }
    if (!authenticated) {
      intervalCoverage = unanchored(intervalCoverage);
      perRecordMembership = unanchored(perRecordMembership);
    }
    const claims = [
      { name: "records", ...identity2 },
      { name: "signatures", ...signatures2 },
      { name: "graph_closure", ...plain.graphClosure },
      { name: "checkpoint", ...checkpoint.claim },
      { name: "interval_coverage", ...intervalCoverage },
      { name: "per_record_membership", ...perRecordMembership }
    ];
    if (Object.hasOwn(bundle, "disclosures")) {
      const failed4 = plain.disclosures.filter((d) => d.status !== DISCLOSURE_MATCH && d.status !== "withheld").map((d) => `${d.status}:${d.capsuleId}:${d.member}`);
      claims.push({
        name: "disclosures",
        ...failed4.length ? fail(...failed4) : pass()
      });
    }
    const witnesses = await verifyWitnessReceipts(stated.witnesses, checkpoint.signed, checkpoint.cose, options.witnessDirectory);
    const parentWitness = object2(bundle.extensions) && Object.hasOwn(bundle.extensions, PARENT_LOG_WITNESS_KIND) ? await verifyParentLogWitness(bundle.extensions[PARENT_LOG_WITNESS_KIND], checkpoint.signed, checkpoint.cose, options.witnessDirectory) : null;
    const checkpointKey = checkpoint.signed?.key_id;
    const failed3 = claims.some((claim) => claim.status === "fail") || witnesses.status === "fail" || parentWitness?.status === "fail" || categoryCoverageFails(plain.categoryCoverage);
    return {
      ...plain,
      ...parentWitness === null ? {} : {
        extensions: plain.extensions.map((extension) => extension.kind === PARENT_LOG_WITNESS_KIND ? {
          kind: PARENT_LOG_WITNESS_KIND,
          status: parentWitness.status,
          integrityCovered: extension.integrityCovered
        } : extension)
      },
      intervalCoverage,
      perRecordMembership,
      strict: {
        verdict: failed3 ? "INVALID" : claims.every((claim) => claim.status === "pass") ? "VALID" : "INCOMPLETE",
        kindOk: true,
        claims,
        witnesses: {
          status: witnesses.status,
          findings: witnesses.findings,
          receipts: witnesses.receipts
        },
        records,
        checkpointAuthenticated: authenticated,
        ...checkpoint.signed === undefined ? {} : {
          signedCheckpoint: {
            ...checkpoint.signed,
            witnesses: Array.isArray(stated.witnesses) ? stated.witnesses : []
          }
        },
        signerMatchesCheckpoint: checkpointKey && records.length ? records.every((r) => r.keyId === checkpointKey) : null,
        parentWitness
      }
    };
  }
  function emptyHistory(bundle) {
    return Array.isArray(bundle.records) && bundle.records.length === 0 && !Object.hasOwn(bundle, "root");
  }
  function emptyHistoryForm(bundle) {
    const findings = [];
    if (bundle.bundle_version !== "2" || bundle.bundle_kind !== "evidence-bundle/v2")
      findings.push("bundle_version_or_kind_invalid");
    const complete = object2(bundle.completeness) ? bundle.completeness : {};
    const missing = complete.missing;
    if (!object2(bundle.completeness) || complete.records_mode !== "complete" || complete.payloads_mode !== "none" || Object.hasOwn(complete, "missing") && (!Array.isArray(missing) || missing.length !== 0))
      findings.push("empty_history_completeness_invalid");
    for (const name of [
      "completeness_certificate",
      "disclosures",
      "disclosure_record"
    ])
      if (Object.hasOwn(bundle, name))
        findings.push(`empty_history_carries:${name}`);
    return findings.length > 0 ? fail(...findings) : pass();
  }
  var capsuleIdOf = (record) => typeof record.capsule_id === "string" ? record.capsule_id : "";
  function byCodePoint2(a, b) {
    const left = Array.from(a, (c) => c.codePointAt(0)), right = Array.from(b, (c) => c.codePointAt(0));
    for (let i = 0;i < Math.min(left.length, right.length); i += 1)
      if (left[i] !== right[i])
        return left[i] - right[i];
    return left.length - right.length;
  }
  var sameJson = (stated, signed) => typeof stated === typeof signed && stated === signed;
  async function strictCheckpoint(stated, certificate) {
    const encoded = stated.cose;
    if (encoded === undefined || encoded === null)
      return {
        claim: { status: "withheld", findings: ["checkpoint_signature_absent"] }
      };
    const checkpointMetadata2 = await loadCheckpointMetadata();
    if (!checkpointMetadata2)
      return {
        claim: {
          status: "withheld",
          findings: ["checkpoint_verifier_unavailable"]
        }
      };
    const cose = decodeCose(encoded);
    if (cose === undefined)
      return { claim: fail("checkpoint_signature_malformed") };
    const signed = await signedCheckpointFields(cose, checkpointMetadata2);
    if (signed === undefined)
      return { claim: fail("checkpoint_signature_invalid") };
    const findings = [
      ...SIGNED_CHECKPOINT_FIELDS.filter((name) => Object.hasOwn(stated, name) && !sameJson(stated[name], signed[name]) || name === "log_id" && Object.hasOwn(certificate, "log_id") && !sameJson(certificate.log_id, signed.log_id)).map((name) => `checkpoint_field_mismatch:${name}`),
      ...["log_id", "mmr_size", "root"].filter((name) => !Object.hasOwn(stated, name)).map((name) => `checkpoint_field_missing:${name}`)
    ];
    if (findings.length)
      return { claim: fail(...findings) };
    return { claim: pass(), signed, cose };
  }
  function unanchored(claim) {
    if (claim.status === "fail")
      return claim;
    return {
      status: "withheld",
      findings: [...new Set([...claim.findings, "checkpoint_unverified"])]
    };
  }
  async function selectedMembership(bundle, rootHex, size, logId) {
    const certificate = bundle.completeness_certificate;
    const members = object2(certificate) ? certificate.memberships : undefined;
    if (!object2(certificate) || !object2(members) || Object.hasOwn(certificate, "non_record_leaves") || certificate.range_root !== rootHex || certificate.log_id !== logId || typeof logId !== "string" || !isHex64(rootHex) || !integer(size))
      return fail("completeness_certificate_invalid");
    const root = hex2(rootHex);
    const ids = (Array.isArray(bundle.records) ? bundle.records : []).filter(object2).map(capsuleIdOf);
    const findings = [], seen = new Set;
    for (const id of ids) {
      const member = Object.hasOwn(members, id) ? members[id] : undefined;
      const coordinates = object2(member) ? member.log_coordinates : undefined;
      if (!object2(coordinates)) {
        findings.push(`membership_record_unbound:${id}`);
        continue;
      }
      const { seq, leaf_index: index } = coordinates;
      if (coordinates.log_id !== logId || !integer(seq) || !integer(index) || seq < 1 || index !== seq - 1 || seen.has(seq)) {
        findings.push(`membership_coordinates_invalid:${id}`);
        continue;
      }
      seen.add(seq);
      const proof = object2(member) ? parseProof(member.inclusion_proof) : undefined;
      if (!proof || !isHex64(id) || proof.size !== size || proof.leaf_index !== index || !await verifyProof(root, id, proof, index))
        findings.push(`membership_proof_invalid:${id}`);
    }
    for (const id of Object.keys(members).sort(byCodePoint2))
      if (!ids.includes(id))
        findings.push(`membership_record_unknown:${id}`);
    return findings.length ? fail(...findings) : pass();
  }
  async function recordLoggedUnderCheckpoint(bundle, capsuleId) {
    const stated = bundle.checkpoint;
    const certificate = bundle.completeness_certificate;
    if (!object2(stated) || !object2(certificate))
      return;
    const { claim, signed } = await strictCheckpoint(stated, certificate);
    if (claim.status !== "pass" || signed === undefined)
      return;
    if (!isHex64(capsuleId) || !Array.isArray(bundle.records))
      return;
    const record = bundle.records.find((r) => object2(r) && r.capsule_id === capsuleId);
    if (!object2(record))
      return;
    const identity2 = await verifyClass1(record);
    if (!identity2.ok || identity2.capsuleId !== capsuleId)
      return;
    const members = certificate.memberships;
    const member = object2(members) && Object.hasOwn(members, capsuleId) ? members[capsuleId] : undefined;
    const coordinates = object2(member) ? member.log_coordinates : undefined;
    if (!object2(coordinates))
      return;
    const { seq, leaf_index: index } = coordinates;
    const { mmr_size: size, root } = signed;
    if (coordinates.log_id !== signed.log_id || !integer(seq) || !integer(index) || seq < 1 || index !== seq - 1 || !integer(size) || !isHex64(root))
      return;
    const proof = parseProof(member.inclusion_proof);
    if (proof === undefined || proof.size !== size || proof.leaf_index !== index)
      return;
    try {
      if (!await verifyProof(hex2(root), capsuleId, proof, index))
        return;
    } catch {
      return;
    }
    return signed;
  }
  function membershipSeqs(bundle) {
    const certificate = bundle.completeness_certificate;
    const members = object2(certificate) ? certificate.memberships : undefined;
    const out = new Map;
    if (object2(members))
      for (const [id, member] of Object.entries(members)) {
        const coordinates = object2(member) ? member.log_coordinates : undefined;
        const seq = object2(coordinates) ? coordinates.seq : undefined;
        if (integer(seq))
          out.set(id, seq);
      }
    return out;
  }
  async function collectRecords(raw) {
    const records = new Map, results = {}, findings = [];
    if (!Array.isArray(raw))
      return { records, results, findings: ["records_malformed"] };
    for (const [index, record] of raw.entries()) {
      if (!object2(record)) {
        findings.push(`record_malformed:${index}`);
        continue;
      }
      const id = record.capsule_id;
      if (!isHex64(id)) {
        findings.push(`record_identity_invalid:${index}`);
        continue;
      }
      if (records.has(id)) {
        findings.push(`record_duplicate:${id}`);
        continue;
      }
      const result = await verifyClass1(record);
      results[id] = result;
      if (!result.ok || result.capsuleId !== id) {
        findings.push(`record_identity_invalid:${id}`);
        continue;
      }
      records.set(id, record);
    }
    return { records, results, findings };
  }
  function graph(bundle, records, recordFindings) {
    const findings = [...recordFindings];
    if (bundle.bundle_version !== "2" || bundle.bundle_kind !== "evidence-bundle/v2")
      findings.push("bundle_version_or_kind_invalid");
    const root = bundle.root;
    if (!isHex64(root) || !records.has(root))
      return fail(...findings, "root_not_supplied_with_matching_identity");
    const complete = bundle.completeness;
    if (!object2(complete))
      return fail(...findings, "completeness_malformed");
    const depth = complete.closure_depth ?? 2;
    if (!integer(depth) || depth < 0)
      return fail(...findings, "closure_depth_invalid");
    const missingRaw = complete.missing ?? [];
    if (!Array.isArray(missingRaw) || missingRaw.some((id) => !isHex64(id)))
      return fail(...findings, "missing_malformed");
    const missing = new Set(missingRaw);
    if (missing.size !== missingRaw.length)
      findings.push("missing_duplicate");
    if (complete.records_mode !== (missing.size ? "declared_incomplete" : "complete"))
      findings.push("records_mode_mismatch");
    let frontier = [root];
    const visited = new Set([root]), dangling = new Set;
    for (let level = 0;level < depth && frontier.length; level += 1) {
      const next = [];
      for (const source of frontier)
        for (const target of citations(records.get(source)))
          if (records.has(target)) {
            if (!visited.has(target)) {
              visited.add(target);
              next.push(target);
            }
          } else if (!missing.has(target) && !dangling.has(target)) {
            dangling.add(target);
            findings.push(`citation_dangling:${target}`);
          }
      frontier = next;
    }
    return findings.length ? fail(...findings) : missing.size ? { status: "withheld", findings: ["declared_incomplete"] } : pass();
  }
  function citations(record) {
    const targets = [], chain = record.chain;
    if (object2(chain) && typeof chain.parent_capsule_id === "string")
      targets.push(chain.parent_capsule_id);
    if (Array.isArray(record.references)) {
      for (const reference of record.references)
        if (object2(reference) && reference.type === "agent-action-capsule" && reference.digest_alg === "SHA-256" && typeof reference.digest === "string")
          targets.push(reference.digest);
    }
    return targets;
  }
  async function completeness(bundle, records) {
    if (!object2(bundle.completeness_certificate) || !object2(bundle.checkpoint)) {
      const absent = {
        status: "withheld",
        findings: ["completeness_evidence_absent"]
      };
      return [absent, absent];
    }
    const certificate = bundle.completeness_certificate;
    if (object2(bundle.completeness) && Object.hasOwn(bundle.completeness, "selection")) {
      if (bundle.completeness.selection === SELECTION_PRODUCER_SELECTED)
        return plainSelected(bundle, bundle.checkpoint);
      const unsupported = {
        status: "withheld",
        findings: [CERTIFICATE_MODE_UNSUPPORTED]
      };
      return [unsupported, unsupported];
    }
    const parsed = parseCertificate(certificate, bundle.checkpoint);
    if (!parsed)
      return [
        fail("completeness_certificate_invalid"),
        fail("completeness_certificate_invalid")
      ];
    if (!await rangeValid(parsed.root, parsed.firstSeq, parsed.lastSeq, certificate, parsed.rangeProof))
      return [fail("range_proof_invalid"), fail("range_proof_invalid")];
    const checkpointStatus = await authenticateCheckpoint(bundle.checkpoint, parsed.logId, parsed.root, parsed.rangeProof.size);
    if (checkpointStatus === "invalid")
      return [
        fail("checkpoint_authentication_invalid"),
        fail("checkpoint_authentication_invalid")
      ];
    const { findings, failed: failed3 } = await memberships(parsed.root, parsed.logId, parsed.firstSeq, parsed.lastSeq, certificate, records, bundle.completeness, parsed.rangeProof.size);
    const qualifier = checkpointStatus === "verified" ? [] : ["checkpoint_unverified"];
    const interval = { status: "pass", findings: qualifier };
    if (failed3)
      return [interval, fail(...findings)];
    if (findings.length)
      return [
        interval,
        { status: "withheld", findings: [...findings, ...qualifier] }
      ];
    return [interval, { status: "pass", findings: [...qualifier] }];
  }
  async function plainSelected(bundle, checkpoint) {
    const interval = {
      status: "withheld",
      findings: ["selection_not_checkable"]
    };
    const membership = await selectedMembership(bundle, checkpoint.root, checkpoint.mmr_size, checkpoint.log_id);
    if (membership.status !== "pass")
      return [interval, membership];
    const status = await authenticateCheckpoint(checkpoint, checkpoint.log_id, hex2(checkpoint.root), checkpoint.mmr_size);
    if (status === "invalid")
      return [interval, fail("checkpoint_authentication_invalid")];
    return [
      interval,
      status === "verified" ? pass() : { status: "pass", findings: ["checkpoint_unverified"] }
    ];
  }
  async function authenticateCheckpoint(checkpoint, logId, root, size) {
    if (!Object.hasOwn(checkpoint, "cose"))
      return "unverified";
    if (typeof checkpoint.cose !== "string" || !/^[A-Za-z0-9_-]*$/u.test(checkpoint.cose))
      return "invalid";
    const checkpointMetadata2 = await loadCheckpointMetadata();
    if (!checkpointMetadata2)
      return "unverified";
    try {
      const metadata = await checkpointMetadata2(base64UrlDecode(checkpoint.cose));
      return metadata && metadata.logId === logId && metadata.size === BigInt(size) && metadata.root === Array.from(root, (byte) => byte.toString(16).padStart(2, "0")).join("") ? "verified" : "invalid";
    } catch {
      return "invalid";
    }
  }
  function parseCertificate(certificate, checkpoint) {
    const { log_id: logId, range_root: rootHex, first_seq: firstSeq, last_seq: lastSeq } = certificate;
    if (typeof logId !== "string" || !isHex64(rootHex) || !integer(firstSeq) || !integer(lastSeq) || firstSeq < 1 || lastSeq < firstSeq || checkpoint.root !== rootHex)
      return;
    const range = parseRangeProof(certificate.range_proof);
    if (!range || checkpoint.mmr_size !== range.size)
      return;
    const { fromSeq, toSeq, size, fromIndex, toIndex, witness } = range;
    return {
      root: hex2(rootHex),
      logId,
      firstSeq,
      lastSeq,
      rangeProof: {
        fromSeq,
        toSeq,
        size,
        fromIndex,
        toIndex,
        proof: {
          v: 1,
          kind: "range",
          size,
          from_index: fromIndex,
          to_index: toIndex,
          witness
        }
      }
    };
  }
  function parseRangeProof(raw) {
    const range = object2(raw) ? raw : undefined, fromSeq = range?.from_seq, toSeq = range?.to_seq, size = range?.size, fromIndex = range?.from_index, toIndex = range?.to_index, witness = range?.witness;
    if (!integer(fromSeq) || !integer(toSeq) || !integer(size) || !integer(fromIndex) || !integer(toIndex) || fromSeq < 1 || toSeq < fromSeq || size < 0 || fromIndex < 0 || toIndex < fromIndex || !Array.isArray(witness) || !witness.every(isHex64))
      return;
    return { fromSeq, toSeq, size, fromIndex, toIndex, witness };
  }
  async function rangeValid(root, first, last, certificate, proof) {
    const leaves = leafCount(BigInt(proof.size));
    const raw = certificate.body_digests;
    if (leaves === undefined || leaves !== BigInt(last) || proof.fromSeq !== first || proof.toSeq !== last || proof.fromIndex !== first - 1 || proof.toIndex !== last - 1 || !Array.isArray(raw) || raw.length !== last - first + 1 || !raw.every(isHex64))
      return false;
    return verifyRange2(root, BigInt(proof.size), BigInt(proof.fromIndex), BigInt(proof.toIndex), raw.map(hex2), proof.proof);
  }
  async function memberships(root, logId, first, last, certificate, records, completeness2, checkpointSize) {
    const raw = certificate.memberships;
    if (!object2(raw))
      return { findings: ["memberships_absent"], failed: true };
    const bySequence = new Set, boundRecords = new Set, findings = [];
    for (const [id, member] of Object.entries(raw)) {
      if (!isHex64(id) || !records.has(id) || !object2(member)) {
        findings.push(`membership_record_unknown:${id}`);
        continue;
      }
      const coordinates = object2(member.log_coordinates) ? member.log_coordinates : undefined;
      if (!coordinates) {
        findings.push(`membership_coordinates_missing:${id}`);
        continue;
      }
      const { seq, leaf_index: leaf } = coordinates;
      if (coordinates.log_id !== logId || !integer(seq) || !integer(leaf) || seq < first || seq > last || leaf !== seq - 1) {
        findings.push(`membership_coordinates_invalid:${id}`);
        continue;
      }
      if (bySequence.has(seq)) {
        findings.push(`membership_seq_duplicate:${seq}`);
        continue;
      }
      bySequence.add(seq);
      boundRecords.add(id);
      const proof = parseProof(member.inclusion_proof);
      if (!proof || proof.leaf_index !== leaf || proof.size !== checkpointSize || !await verifyProof(root, id, proof, leaf))
        findings.push(`membership_proof_invalid:${id}`);
    }
    let leafSeqs = new Set, unsupported = 0;
    if (Object.hasOwn(certificate, "non_record_leaves")) {
      const leaves = await nonRecordLeaves(certificate.non_record_leaves, first, last, certificate.body_digests, statedSeqs(raw));
      findings.push(...leaves.findings);
      leafSeqs = leaves.accounted;
      unsupported = leaves.findings.filter((f) => f.startsWith(UNSUPPORTED_LEAF)).length;
    }
    for (let seq = first;seq <= last; seq += 1)
      if (!bySequence.has(seq) && !leafSeqs.has(seq))
        findings.push(`membership_record_missing:${seq}`);
    const declaredMissing = object2(completeness2) && Array.isArray(completeness2.missing) ? new Set(completeness2.missing.filter(isHex64)) : new Set;
    for (const id of records.keys())
      if (!boundRecords.has(id) && !declaredMissing.has(id))
        findings.push(`membership_record_unbound:${id}`);
    return { findings, failed: findings.length > unsupported };
  }
  var UNSUPPORTED_LEAF = "non_record_leaf_type_unsupported:";
  var PADDING = "padding";
  var PADDING_MEMBERS = [
    "capsule_id",
    "epistemic_type",
    "record_type",
    "store_nonce"
  ];
  function statedSeqs(members) {
    const out = new Set;
    for (const member of Object.values(members)) {
      const coordinates = object2(member) ? member.log_coordinates : undefined;
      const seq = object2(coordinates) ? coordinates.seq : undefined;
      if (integer(seq))
        out.add(seq);
    }
    return out;
  }
  async function nonRecordLeaves(raw, first, last, bodyDigests, recordSeqs) {
    const accounted = new Set;
    if (!Array.isArray(raw))
      return { findings: ["non_record_leaves_malformed"], accounted };
    const digests = Array.isArray(bodyDigests) ? bodyDigests : [];
    const findings = [];
    for (const [index, element2] of raw.entries()) {
      if (!object2(element2)) {
        findings.push(`non_record_leaf_element_invalid:${index}`);
        continue;
      }
      const seq = element2.seq;
      if (!integer(seq) || seq < first || seq > last || recordSeqs.has(seq) || accounted.has(seq)) {
        findings.push(`non_record_leaf_seq_invalid:${index}`);
        continue;
      }
      accounted.add(seq);
      const content = element2.content;
      const recordType = object2(content) ? content.record_type : undefined;
      if (!object2(content) || typeof recordType !== "string") {
        findings.push(`non_record_leaf_malformed:${seq}`);
        continue;
      }
      if (recordType !== PADDING) {
        findings.push(`${UNSUPPORTED_LEAF}${seq}`);
        continue;
      }
      const names = Object.keys(content).sort();
      if (names.length !== PADDING_MEMBERS.length || names.some((name, i) => name !== PADDING_MEMBERS[i]) || content.epistemic_type !== "producer_claim" || !isHex64(content.store_nonce) || !isHex64(content.capsule_id)) {
        findings.push(`non_record_leaf_malformed:${seq}`);
        continue;
      }
      const leaf = await paddingLeaf(content);
      if (leaf !== content.capsule_id || leaf !== digests[seq - first])
        findings.push(`non_record_leaf_mismatch:${seq}`);
    }
    return { findings, accounted };
  }
  async function paddingLeaf(content) {
    return jsonDigest(Object.fromEntries(Object.entries(content).filter(([name]) => name !== "capsule_id")));
  }
  async function disclosures(raw, records) {
    if (raw === undefined)
      raw = {};
    if (!object2(raw))
      return [{ capsuleId: "", member: "", status: DISCLOSURE_MISMATCH }];
    const findings = [];
    for (const [id, record] of [...records.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      if (Object.hasOwn(raw, id) && !object2(raw[id]))
        continue;
      const supplied = object2(raw[id]) ? raw[id] : {};
      for (const [member, path2] of Object.entries(disclosureEligibleFields))
        if (!Object.hasOwn(supplied, member) && typeof resolveDisclosurePath(record, path2) === "string")
          findings.push({ capsuleId: id, member, status: "withheld" });
    }
    for (const id of Object.keys(raw).sort()) {
      const members = raw[id], record = records.get(id);
      if (!object2(members) || !record) {
        findings.push({ capsuleId: id, member: "", status: DISCLOSURE_MISMATCH });
        continue;
      }
      for (const member of Object.keys(members).sort()) {
        const path2 = Object.hasOwn(disclosureEligibleFields, member) ? disclosureEligibleFields[member] : undefined;
        if (!path2) {
          findings.push({
            capsuleId: id,
            member,
            status: DISCLOSURE_INELIGIBLE_FIELD
          });
          continue;
        }
        const committed = resolveDisclosurePath(record, path2);
        if (!isHex64(committed)) {
          findings.push({
            capsuleId: id,
            member,
            status: DISCLOSURE_NO_COMMITTED_DIGEST
          });
          continue;
        }
        let status = DISCLOSURE_MISMATCH;
        try {
          if (await jsonDigest(members[member]) === committed)
            status = DISCLOSURE_MATCH;
        } catch {}
        findings.push({ capsuleId: id, member, status });
      }
    }
    return findings;
  }
  async function extensions(bundle, covered, options) {
    const raw = bundle.extensions;
    if (!object2(raw))
      return [];
    const results = [];
    for (const kind of Object.keys(raw).sort()) {
      const interpreter = extensionInterpreter(kind, bundle);
      const composed = kind === COMPOSED_KIND ? {
        composed: await verifyComposed(raw[kind], (member) => verifyBundle(member, { ...options, strict: false }), {
          candidateKeys: options.candidateKeys ?? [],
          controllerBindings: options.controllerBindings ?? [],
          bindingRevocations: options.bindingRevocations ?? [],
          ...options.refusalSignature === undefined ? {} : { refusalSignature: options.refusalSignature },
          ...options.responseSignature === undefined ? {} : { responseSignature: options.responseSignature }
        })
      } : {};
      results.push(interpreter === undefined ? {
        kind,
        status: "uninterpreted",
        integrityCovered: covered,
        ...composed
      } : {
        kind,
        status: "interpreted",
        interpreter,
        integrityCovered: covered,
        ...composed
      });
    }
    return results;
  }
  var contexts = new WeakSet;

  class ReadonlyMapView {
    #map;
    constructor(map) {
      this.#map = map;
      Object.freeze(this);
    }
    get size() {
      return this.#map.size;
    }
    get(key) {
      return this.#map.get(key);
    }
    has(key) {
      return this.#map.has(key);
    }
    forEach(callback, thisArg) {
      this.#map.forEach((value, key) => callback.call(thisArg, value, key, this));
    }
    entries() {
      return this.#map.entries();
    }
    keys() {
      return this.#map.keys();
    }
    values() {
      return this.#map.values();
    }
    [Symbol.iterator]() {
      return this.#map.entries();
    }
  }
  Object.freeze(ReadonlyMapView.prototype);
  var WITHHELD = Object.freeze({ state: "withheld" });
  var MISMATCHED = Object.freeze({
    state: "disclosure_mismatch"
  });

  // src/aac-crypto.js
  init_chunk_L6ZLKNEI();
  var text = new TextDecoder("utf-8", { fatal: true });
  var digestFailureCount = 0;
  var digestUnobservable = false;
  function installDigestGuard() {
    const subtle = globalThis.crypto?.subtle;
    if (!subtle || typeof subtle.digest !== "function")
      return;
    if (subtle.digest.guarded)
      return;
    const real = subtle.digest.bind(subtle);
    const guarded = function digest2(...args) {
      let pending;
      try {
        pending = real(...args);
      } catch (e) {
        digestFailureCount++;
        throw e;
      }
      return Promise.resolve(pending).catch((e) => {
        digestFailureCount++;
        throw e;
      });
    };
    guarded.guarded = true;
    try {
      subtle.digest = guarded;
    } catch (e) {}
    if (subtle.digest !== guarded)
      digestUnobservable = true;
  }
  installDigestGuard();
  globalThis.AacCrypto = Object.freeze({
    computeCapsuleId,
    verifyClass1,
    verifyDisclosureEnvelope,
    verifyBundle,
    verifyRecordSignature,
    probeEd25519,
    encodeFragment,
    decodeFragment,
    jsonDigest,
    sha256,
    verifyEd25519,
    digestFailures() {
      return digestFailureCount;
    },
    digestWatched() {
      return !digestUnobservable;
    },
    canonicalPayloadText(value) {
      return text.decode(jcs(value));
    }
  });
})();
