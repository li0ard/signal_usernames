import { cbc } from "@noble/ciphers/aes.js";
import { bytesToHex, concatBytes, randomBytes, type TArg, type TRet } from "@noble/ciphers/utils.js";
import { equalBytes } from "@noble/curves/utils.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { base64urlnopad } from "@scure/base";
import { ENTROPY_SIZE, HMAC_LEN, IV_SIZE, KEY_SIZE, LABEL_AUTHENTICATION_KEY, LABEL_ENCRYPTION_KEY } from "./const.js";
import { UsernameData } from "./proto/username.js";

export const encryptUsername = (
    username: string,
    entropy: TArg<Uint8Array> = randomBytes(ENTROPY_SIZE),
): TRet<Uint8Array> => {
    const AES_BLOCK_SIZE = 16;
    const padding = new Uint8Array(Math.max(0, (AES_BLOCK_SIZE * 3) - username.length));

    const username_data = new UsernameData({ username, padding });
    const ptext = username_data.serializeBinary();
    console.log(username_data.toObject())
    if(ptext.length >= AES_BLOCK_SIZE * 4) throw new Error("Can't encrypt username. Input data too long");

    const iv = randomBytes(IV_SIZE);
    const aes_key = hkdf(sha256, entropy, undefined, LABEL_ENCRYPTION_KEY, KEY_SIZE);
    const mac_key = hkdf(sha256, entropy, undefined, LABEL_AUTHENTICATION_KEY, KEY_SIZE);
    const ctext = cbc(aes_key, iv).encrypt(ptext);

    const buf = concatBytes(iv, ctext);
    return concatBytes(
        buf,
        hmac(sha256, mac_key, buf)
    );
}

export const decryptUsername = (
    entropy: TArg<Uint8Array>,
    encrypted_username: TArg<Uint8Array>
): string => {
    const len = encrypted_username.length;
    if (len <= IV_SIZE + HMAC_LEN) throw new Error("UsernameLinkDataTooShort");

    const mac_key = hkdf(sha256, entropy, undefined, LABEL_AUTHENTICATION_KEY, KEY_SIZE);
    const expected_hash = encrypted_username.subarray(-HMAC_LEN);
    const iv_and_ctext = encrypted_username.subarray(0, -HMAC_LEN);

    const actual_hash = hmac(sha256, mac_key, iv_and_ctext);
    if(!equalBytes(actual_hash, expected_hash)) throw new Error("Invalid HMAC");

    const iv = iv_and_ctext.subarray(0, IV_SIZE);
    const ctext = iv_and_ctext.subarray(IV_SIZE);
    const aes_key = hkdf(sha256, entropy, undefined, LABEL_ENCRYPTION_KEY, KEY_SIZE);

    const ptext = cbc(aes_key, iv).decrypt(ctext);
    const username_data = UsernameData.deserializeBinary(ptext);

    return username_data.username;
}

export const parserUsernameLink = (link: string): { entropy: TRet<Uint8Array>, server_uuid: string } => {
    const hash = new URL(link).hash;
    if(hash.length == 0) throw new Error("Invalid URL");
    if(!hash.startsWith("#eu")) throw new Error("Invalid URL, must starts with \"#eu\"");

    const [_eu, encoded_entropy_and_server_uuid] = hash.split("/");
    if(!encoded_entropy_and_server_uuid) throw new Error("Invalid URL, missing part after \"#eu\"");
    
    const entropy_and_server_uuid = base64urlnopad.decode(encoded_entropy_and_server_uuid);
    const entropy = entropy_and_server_uuid.subarray(0, ENTROPY_SIZE) as TRet<Uint8Array>;
    const server_uuid = entropy_and_server_uuid.subarray(ENTROPY_SIZE);

    const formatted_uuid = `${bytesToHex(server_uuid.subarray(0,4))}-${bytesToHex(server_uuid.subarray(4,6))}-${bytesToHex(server_uuid.subarray(6,8))}-${bytesToHex(server_uuid.subarray(8,10))}-${bytesToHex(server_uuid.subarray(10))}`

    return { entropy, server_uuid: formatted_uuid }
}