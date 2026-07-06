import { ristretto255_hasher } from "@noble/curves/ed25519.js";

// Taken from https://github.com/signalapp/libsignal/blob/main/rust/usernames/src/constants.rs#L18-L34
// Generation code: https://github.com/signalapp/libsignal/blob/main/rust/usernames/src/constants.rs#L61-L73
export const BASE_POINTS = [
    // G1
    ristretto255_hasher.Point.fromHex("60b993663a3daecc4c852f533547e305388c2a50a58393ea277de4abf3de543a"),
    // G2
    ristretto255_hasher.Point.fromHex("f2b6f1c826fa3640206f3b58b2286bdefdfda6a54ff902f204a72de737d26157"),
    // G3
    ristretto255_hasher.Point.fromHex("0606bd3abfce4e9617d448fb2caeb6cc028ec9a2b62b10b3d9eb2948da6f3f53"),
];

export const ENTROPY_SIZE = 32,
    MAX_NICKNAME_LENGTH = 48,
    HMAC_LEN = 32,
    KEY_SIZE = 32,
    IV_SIZE = 16;
export const LABEL_ENCRYPTION_KEY = new TextEncoder().encode("Signal Username Link Encryption Key");
export const LABEL_AUTHENTICATION_KEY = new TextEncoder().encode("Signal Username Link Authentication Key");