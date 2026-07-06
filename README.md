# signal_usernames

Signal usernames research ([Article (in Russian)](https://blog.li0ard.rest/editor/signal_usernames))

This repository explores the generation and parsing of `signal.me` links and how to retrieve an account identifier (ACI) by nickname

- `username.ts` - Ristretto255-based hash algorithm for nicknames
- `usernamelinks.ts` - Encryption and decryption of `signal.me` links