import { base64urlnopad } from "@scure/base";
import { computeUsernameHash } from "./username.js";
import { decryptUsername, parserUsernameLink } from "./usernamelinks.js";

// Wrapper for requests with proxy
const _fetch = async (url: string) => await fetch(url, {
    proxy: "http://127.0.0.1:2080"
});

type ACIResponse = { uuid: string };

const lookupByUsername = async (username: string): Promise<ACIResponse> => {
    const hash = base64urlnopad.encode(computeUsernameHash(username));

    return await (await _fetch(`https://chat.signal.org/v1/accounts/username_hash/${hash}`)).json() as ACIResponse;
}

const lookupByLink = async (link: string): Promise<ACIResponse> => {
    const { entropy, server_uuid } = parserUsernameLink(link);

    const response = await (
        await fetch(`https://chat.signal.org/v1/accounts/username_link/${server_uuid}`)
    ).json() as { usernameLinkEncryptedValue: string };
    const username = decryptUsername(entropy, base64urlnopad.decode(response.usernameLinkEncryptedValue));

    return lookupByUsername(username);
}

console.log(await lookupByUsername("moxie.01"));