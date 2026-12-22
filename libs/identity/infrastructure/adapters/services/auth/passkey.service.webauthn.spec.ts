import {
    createHash,
    generateKeyPairSync,
    randomBytes,
    sign,
} from 'node:crypto';

import { UnauthorizedException } from '@nestjs/common';

import type {
    CreateUserPasskey,
    CreateWebAuthnChallenge,
    IUserPasskey,
    IWebAuthnChallenge,
} from '@libs/identity/domain/passkey/interfaces/passkey.interface';

import { PasskeyService } from './passkey.service';

/**
 * Passkey registration and sign-in through the real @simplewebauthn checks
 * (nothing mocked), against a software authenticator that makes and signs
 * credentials the way a device does: ES256 keys, "none" attestation.
 */

// ---- minimal CBOR encoder (ints, text, bytes, maps) ----------------------
const head = (major: number, n: number) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(n, 1);
    return b;
};
const cbor = (v: unknown): Buffer => {
    if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
    if (typeof v === 'string') {
        const s = Buffer.from(v, 'utf8');
        return Buffer.concat([head(3, s.length), s]);
    }
    if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), v]);
    const entries =
        v instanceof Map ? [...v.entries()] : Object.entries(v as object);
    return Buffer.concat([
        head(5, entries.length),
        ...entries.flatMap(([k, val]) => [cbor(k), cbor(val)]),
    ]);
};

const sha256 = (data: Buffer | string) =>
    createHash('sha256').update(data).digest();
const b64url = (b: Buffer) => b.toString('base64url');

const ORIGIN = 'http://localhost:3010';
const RP_ID = 'localhost';

function softwareAuthenticator(userId: string) {
    const { privateKey, publicKey } = generateKeyPairSync('ec', {
        namedCurve: 'P-256',
    });
    const jwk = publicKey.export({ format: 'jwk' });
    const credentialId = randomBytes(16);
    const coseKey = new Map<number, number | Buffer>([
        [1, 2], // kty: EC2
        [3, -7], // alg: ES256
        [-1, 1], // crv: P-256
        [-2, Buffer.from(jwk.x!, 'base64url')],
        [-3, Buffer.from(jwk.y!, 'base64url')],
    ]);
    const counter = (n: number) => {
        const b = Buffer.alloc(4);
        b.writeUInt32BE(n);
        return b;
    };
    const clientData = (type: string, challenge: string, origin: string) =>
        Buffer.from(
            JSON.stringify({ type, challenge, origin, crossOrigin: false }),
        );

    return {
        create(challenge: string, origin = ORIGIN) {
            const idLen = Buffer.alloc(2);
            idLen.writeUInt16BE(credentialId.length);
            const authData = Buffer.concat([
                sha256(RP_ID),
                Buffer.from([0x45]), // user present + verified + attested data
                counter(0),
                Buffer.alloc(16), // AAGUID
                idLen,
                credentialId,
                cbor(coseKey),
            ]);
            return {
                id: b64url(credentialId),
                rawId: b64url(credentialId),
                type: 'public-key' as const,
                response: {
                    clientDataJSON: b64url(
                        clientData('webauthn.create', challenge, origin),
                    ),
                    attestationObject: b64url(
                        cbor({ fmt: 'none', attStmt: {}, authData }),
                    ),
                    transports: ['internal' as const],
                },
                clientExtensionResults: {},
            };
        },
        get(challenge: string, signCount: number, origin = ORIGIN) {
            const authData = Buffer.concat([
                sha256(RP_ID),
                Buffer.from([0x05]), // user present + verified
                counter(signCount),
            ]);
            const cdj = clientData('webauthn.get', challenge, origin);
            const signature = sign(
                'sha256',
                Buffer.concat([authData, sha256(cdj)]),
                privateKey,
            );
            return {
                id: b64url(credentialId),
                rawId: b64url(credentialId),
                type: 'public-key' as const,
                response: {
                    clientDataJSON: b64url(cdj),
                    authenticatorData: b64url(authData),
                    signature: b64url(signature),
                    userHandle: b64url(Buffer.from(userId, 'utf8')),
                },
                clientExtensionResults: {},
            };
        },
    };
}

// ---- in-memory repositories ------------------------------------------------
function inMemoryRepos(emails: Record<string, string>) {
    const passkeys: IUserPasskey[] = [];
    const challenges: (IWebAuthnChallenge & { consumed: boolean })[] = [];
    return {
        passkeys: {
            create: async (input: CreateUserPasskey) => {
                const row: IUserPasskey = {
                    ...input,
                    uuid: `pk-${passkeys.length + 1}`,
                    userEmail: emails[input.userId],
                    publicKey: Uint8Array.from(input.publicKey),
                    lastUsedAt: null,
                    createdAt: new Date(),
                };
                passkeys.push(row);
                return row;
            },
            findByCredentialId: async (id: string) =>
                passkeys.find((p) => p.credentialId === id) ?? null,
            listByUser: async (userId: string) =>
                passkeys.filter((p) => p.userId === userId),
            countByUser: async (userId: string) =>
                passkeys.filter((p) => p.userId === userId).length,
            recordUse: async (uuid: string, counter: number, at: Date) => {
                const p = passkeys.find((x) => x.uuid === uuid)!;
                p.counter = counter;
                p.lastUsedAt = at;
            },
            rename: async () => true,
            delete: async () => true,
        },
        challenges: {
            create: async (input: CreateWebAuthnChallenge) => {
                challenges.push({
                    uuid: `c-${challenges.length}`,
                    challenge: input.challenge,
                    purpose: input.purpose,
                    userId: input.userId ?? null,
                    expiresAt: input.expiresAt,
                    consumed: false,
                });
            },
            consume: async (challenge: string, purpose: string, now: Date) => {
                const c = challenges.find(
                    (x) =>
                        x.challenge === challenge &&
                        x.purpose === purpose &&
                        !x.consumed &&
                        x.expiresAt > now,
                );
                if (!c) return null;
                c.consumed = true;
                return c;
            },
            deleteExpired: async () => 0,
        },
        stored: passkeys,
    };
}

describe('PasskeyService with real WebAuthn verification', () => {
    const env = process.env;
    const user = { uuid: 'user-1', email: 'dev@example.com' };

    beforeEach(() => {
        process.env = { ...env, API_FRONTEND_URL: ORIGIN };
        delete process.env.API_WEBAUTHN_RP_ID;
        delete process.env.API_WEBAUTHN_ORIGIN;
    });
    afterAll(() => {
        process.env = env;
    });

    const setup = async () => {
        const repos = inMemoryRepos({ [user.uuid]: user.email });
        const service = new PasskeyService(
            repos.passkeys as any,
            repos.challenges as any,
        );
        const device = softwareAuthenticator(user.uuid);
        const regOptions = await service.startRegistration(user);
        await service.finishRegistration(
            user,
            device.create(regOptions.challenge) as any,
            'Test device',
        );
        return { service, device, repos };
    };

    it('registers a passkey and signs in with it', async () => {
        const { service, device, repos } = await setup();

        expect(repos.stored).toHaveLength(1);
        expect(repos.stored[0]).toMatchObject({
            userId: user.uuid,
            name: 'Test device',
            deviceType: 'singleDevice',
        });

        const { challenge } = await service.startAuthentication();
        const passkey = await service.finishAuthentication(
            device.get(challenge, 1) as any,
        );

        expect(passkey.userId).toBe(user.uuid);
        expect(passkey.userEmail).toBe(user.email);
        expect(repos.stored[0].counter).toBe(1);
        expect(repos.stored[0].lastUsedAt).toBeInstanceOf(Date);
    });

    it('refuses the same signed response a second time (replay)', async () => {
        const { service, device } = await setup();
        const { challenge } = await service.startAuthentication();
        const assertion = device.get(challenge, 1) as any;

        await service.finishAuthentication(assertion);
        await expect(
            service.finishAuthentication(assertion),
        ).rejects.toBeInstanceOf(UnauthorizedException);
    });

    it('refuses a counter that did not move forward (cloned key)', async () => {
        const { service, device } = await setup();

        const first = await service.startAuthentication();
        await service.finishAuthentication(
            device.get(first.challenge, 5) as any,
        );

        const second = await service.startAuthentication();
        await expect(
            service.finishAuthentication(
                device.get(second.challenge, 5) as any,
            ),
        ).rejects.toBeInstanceOf(UnauthorizedException);
    });

    it('refuses a response signed for another site (phishing origin)', async () => {
        const { service, device } = await setup();
        const { challenge } = await service.startAuthentication();

        await expect(
            service.finishAuthentication(
                device.get(
                    challenge,
                    1,
                    'https://kodus-login.evil.test',
                ) as any,
            ),
        ).rejects.toBeInstanceOf(UnauthorizedException);
    });

    it('refuses a challenge the API never issued', async () => {
        const { service, device } = await setup();

        await expect(
            service.finishAuthentication(
                device.get(b64url(randomBytes(32)), 1) as any,
            ),
        ).rejects.toBeInstanceOf(UnauthorizedException);
    });
});
