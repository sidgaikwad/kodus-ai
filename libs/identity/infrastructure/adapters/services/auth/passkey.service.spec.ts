import {
    BadRequestException,
    ConflictException,
    NotFoundException,
    UnauthorizedException,
} from '@nestjs/common';
import {
    generateAuthenticationOptions,
    generateRegistrationOptions,
    verifyAuthenticationResponse,
    verifyRegistrationResponse,
} from '@simplewebauthn/server';

import { IUserPasskey } from '@libs/identity/domain/passkey/interfaces/passkey.interface';

import {
    MAX_PASSKEYS_PER_USER,
    PasskeyService,
    challengeFromResponse,
    normalizePasskeyName,
} from './passkey.service';
import { resolveWebAuthnRelyingParty } from './webauthn-config';

jest.mock('@simplewebauthn/server', () => ({
    generateRegistrationOptions: jest.fn(),
    generateAuthenticationOptions: jest.fn(),
    verifyRegistrationResponse: jest.fn(),
    verifyAuthenticationResponse: jest.fn(),
}));

const b64url = (s: string) => Buffer.from(s, 'utf8').toString('base64url');
const clientData = (challenge: string) =>
    b64url(JSON.stringify({ type: 'webauthn.get', challenge }));

const USER = { uuid: 'user-1', email: 'dev@example.com' };

const passkey = (over: Partial<IUserPasskey> = {}): IUserPasskey => ({
    uuid: 'pk-1',
    userId: USER.uuid,
    userEmail: USER.email,
    credentialId: 'cred-1',
    publicKey: new Uint8Array([1, 2, 3]),
    counter: 5,
    transports: ['internal'],
    deviceType: 'multiDevice',
    backedUp: true,
    name: 'MacBook',
    lastUsedAt: null,
    createdAt: new Date('2026-12-01T00:00:00Z'),
    ...over,
});

const makeService = () => {
    const passkeys = {
        create: jest.fn(async (input) =>
            passkey({ uuid: 'pk-new', ...input, userEmail: USER.email }),
        ),
        findByCredentialId: jest.fn().mockResolvedValue(null),
        listByUser: jest.fn().mockResolvedValue([]),
        countByUser: jest.fn().mockResolvedValue(0),
        recordUse: jest.fn().mockResolvedValue(undefined),
        rename: jest.fn().mockResolvedValue(true),
        delete: jest.fn().mockResolvedValue(true),
    };
    const challenges = {
        create: jest.fn().mockResolvedValue(undefined),
        consume: jest.fn().mockResolvedValue(null),
        deleteExpired: jest.fn().mockResolvedValue(0),
    };
    const service = new PasskeyService(passkeys as any, challenges as any);
    return { service, passkeys, challenges };
};

describe('PasskeyService', () => {
    const env = process.env;

    beforeEach(() => {
        jest.clearAllMocks();
        process.env = { ...env, API_FRONTEND_URL: 'https://app.kodus.test' };
        delete process.env.API_WEBAUTHN_RP_ID;
        delete process.env.API_WEBAUTHN_ORIGIN;
    });

    afterAll(() => {
        process.env = env;
    });

    describe('registration', () => {
        it('stores the challenge for the signed-in user and excludes their passkeys', async () => {
            const { service, passkeys, challenges } = makeService();
            passkeys.listByUser.mockResolvedValue([passkey()]);
            (generateRegistrationOptions as jest.Mock).mockResolvedValue({
                challenge: 'reg-challenge',
            });

            await service.startRegistration(USER);

            expect(generateRegistrationOptions).toHaveBeenCalledWith(
                expect.objectContaining({
                    rpID: 'app.kodus.test',
                    userName: USER.email,
                    excludeCredentials: [
                        { id: 'cred-1', transports: ['internal'] },
                    ],
                    authenticatorSelection: {
                        residentKey: 'required',
                        userVerification: 'required',
                    },
                }),
            );
            expect(challenges.create).toHaveBeenCalledWith(
                expect.objectContaining({
                    challenge: 'reg-challenge',
                    purpose: 'registration',
                    userId: USER.uuid,
                }),
            );
        });

        it('refuses a new passkey once the user has the maximum', async () => {
            const { service, passkeys } = makeService();
            passkeys.listByUser.mockResolvedValue(
                Array.from({ length: MAX_PASSKEYS_PER_USER }, (_, i) =>
                    passkey({ uuid: `pk-${i}` }),
                ),
            );

            await expect(
                service.startRegistration(USER),
            ).rejects.toBeInstanceOf(BadRequestException);
            expect(generateRegistrationOptions).not.toHaveBeenCalled();
        });

        it('refuses a response whose challenge was already used or expired', async () => {
            const { service, challenges } = makeService();
            challenges.consume.mockResolvedValue(null);

            await expect(
                service.finishRegistration(USER, {
                    response: { clientDataJSON: clientData('old') },
                } as any),
            ).rejects.toBeInstanceOf(BadRequestException);
            expect(verifyRegistrationResponse).not.toHaveBeenCalled();
        });

        it('refuses a challenge that was issued to another user', async () => {
            const { service, challenges } = makeService();
            challenges.consume.mockResolvedValue({
                challenge: 'c',
                userId: 'someone-else',
            });

            await expect(
                service.finishRegistration(USER, {
                    response: { clientDataJSON: clientData('c') },
                } as any),
            ).rejects.toBeInstanceOf(BadRequestException);
            expect(verifyRegistrationResponse).not.toHaveBeenCalled();
        });

        it('saves the verified credential with a cleaned-up name', async () => {
            const { service, passkeys, challenges } = makeService();
            challenges.consume.mockResolvedValue({
                challenge: 'c',
                userId: USER.uuid,
            });
            (verifyRegistrationResponse as jest.Mock).mockResolvedValue({
                verified: true,
                registrationInfo: {
                    credential: {
                        id: 'cred-new',
                        publicKey: new Uint8Array([9]),
                        counter: 0,
                        transports: ['hybrid'],
                    },
                    credentialDeviceType: 'multiDevice',
                    credentialBackedUp: true,
                },
            });

            const summary = await service.finishRegistration(
                USER,
                { response: { clientDataJSON: clientData('c') } } as any,
                '  Work   laptop ',
            );

            expect(challenges.consume).toHaveBeenCalledWith(
                'c',
                'registration',
                expect.any(Date),
            );
            expect(verifyRegistrationResponse).toHaveBeenCalledWith(
                expect.objectContaining({
                    expectedChallenge: 'c',
                    expectedOrigin: 'https://app.kodus.test',
                    expectedRPID: 'app.kodus.test',
                    requireUserVerification: true,
                }),
            );
            expect(passkeys.create).toHaveBeenCalledWith(
                expect.objectContaining({
                    userId: USER.uuid,
                    credentialId: 'cred-new',
                    name: 'Work laptop',
                }),
            );
            expect(summary).not.toHaveProperty('publicKey');
            expect(summary).not.toHaveProperty('credentialId');
        });

        it('refuses a credential that is already registered', async () => {
            const { service, passkeys, challenges } = makeService();
            challenges.consume.mockResolvedValue({
                challenge: 'c',
                userId: USER.uuid,
            });
            (verifyRegistrationResponse as jest.Mock).mockResolvedValue({
                verified: true,
                registrationInfo: {
                    credential: {
                        id: 'cred-1',
                        publicKey: new Uint8Array([9]),
                        counter: 0,
                    },
                    credentialDeviceType: 'singleDevice',
                    credentialBackedUp: false,
                },
            });
            passkeys.findByCredentialId.mockResolvedValue(passkey());

            await expect(
                service.finishRegistration(USER, {
                    response: { clientDataJSON: clientData('c') },
                } as any),
            ).rejects.toBeInstanceOf(ConflictException);
            expect(passkeys.create).not.toHaveBeenCalled();
        });
    });

    describe('sign-in', () => {
        const signInResponse = (over: Record<string, unknown> = {}) =>
            ({
                id: 'cred-1',
                response: {
                    clientDataJSON: clientData('auth-c'),
                    userHandle: b64url(USER.uuid),
                },
                ...over,
            }) as any;

        it('issues options without a user and stores the challenge', async () => {
            const { service, challenges } = makeService();
            (generateAuthenticationOptions as jest.Mock).mockResolvedValue({
                challenge: 'auth-c',
            });

            await service.startAuthentication();

            expect(generateAuthenticationOptions).toHaveBeenCalledWith(
                expect.objectContaining({
                    rpID: 'app.kodus.test',
                    userVerification: 'required',
                }),
            );
            expect(challenges.create).toHaveBeenCalledWith(
                expect.objectContaining({
                    challenge: 'auth-c',
                    purpose: 'authentication',
                    userId: null,
                }),
            );
        });

        it('refuses a replayed or expired challenge', async () => {
            const { service } = makeService();

            await expect(
                service.finishAuthentication(signInResponse()),
            ).rejects.toBeInstanceOf(UnauthorizedException);
            expect(verifyAuthenticationResponse).not.toHaveBeenCalled();
        });

        it('refuses a credential nobody registered', async () => {
            const { service, challenges } = makeService();
            challenges.consume.mockResolvedValue({ challenge: 'auth-c' });

            await expect(
                service.finishAuthentication(signInResponse()),
            ).rejects.toBeInstanceOf(UnauthorizedException);
        });

        it('refuses when the user handle does not match the passkey owner', async () => {
            const { service, passkeys, challenges } = makeService();
            challenges.consume.mockResolvedValue({ challenge: 'auth-c' });
            passkeys.findByCredentialId.mockResolvedValue(passkey());

            await expect(
                service.finishAuthentication(
                    signInResponse({
                        response: {
                            clientDataJSON: clientData('auth-c'),
                            userHandle: b64url('another-user'),
                        },
                    }),
                ),
            ).rejects.toBeInstanceOf(UnauthorizedException);
            expect(verifyAuthenticationResponse).not.toHaveBeenCalled();
        });

        it('refuses when the signature check fails (e.g. a cloned key)', async () => {
            const { service, passkeys, challenges } = makeService();
            challenges.consume.mockResolvedValue({ challenge: 'auth-c' });
            passkeys.findByCredentialId.mockResolvedValue(passkey());
            (verifyAuthenticationResponse as jest.Mock).mockRejectedValue(
                new Error('counter went backwards'),
            );

            await expect(
                service.finishAuthentication(signInResponse()),
            ).rejects.toBeInstanceOf(UnauthorizedException);
            expect(passkeys.recordUse).not.toHaveBeenCalled();
        });

        it('returns the passkey and records the new counter on success', async () => {
            const { service, passkeys, challenges } = makeService();
            challenges.consume.mockResolvedValue({ challenge: 'auth-c' });
            passkeys.findByCredentialId.mockResolvedValue(passkey());
            (verifyAuthenticationResponse as jest.Mock).mockResolvedValue({
                verified: true,
                authenticationInfo: { newCounter: 6 },
            });

            const result = await service.finishAuthentication(signInResponse());

            expect(verifyAuthenticationResponse).toHaveBeenCalledWith(
                expect.objectContaining({
                    expectedChallenge: 'auth-c',
                    expectedOrigin: 'https://app.kodus.test',
                    expectedRPID: 'app.kodus.test',
                    requireUserVerification: true,
                    credential: expect.objectContaining({
                        id: 'cred-1',
                        counter: 5,
                    }),
                }),
            );
            expect(passkeys.recordUse).toHaveBeenCalledWith(
                'pk-1',
                6,
                expect.any(Date),
            );
            expect(result.userEmail).toBe(USER.email);
        });
    });

    describe('managing passkeys', () => {
        it('only renames or deletes passkeys the user owns', async () => {
            const { service, passkeys } = makeService();
            passkeys.rename.mockResolvedValue(false);
            passkeys.delete.mockResolvedValue(false);

            await expect(
                service.rename(USER.uuid, 'pk-x', 'name'),
            ).rejects.toBeInstanceOf(NotFoundException);
            await expect(
                service.remove(USER.uuid, 'pk-x'),
            ).rejects.toBeInstanceOf(NotFoundException);
            expect(passkeys.delete).toHaveBeenCalledWith('pk-x', USER.uuid);
        });
    });
});

describe('passkey helpers', () => {
    it('reads the challenge from clientDataJSON and rejects garbage', () => {
        expect(
            challengeFromResponse({
                response: { clientDataJSON: clientData('abc') },
            }),
        ).toBe('abc');
        expect(
            challengeFromResponse({ response: { clientDataJSON: 'not-json' } }),
        ).toBeNull();
        expect(challengeFromResponse({} as any)).toBeNull();
    });

    it('names a passkey "Passkey" when no name is given', () => {
        expect(normalizePasskeyName('')).toBe('Passkey');
        expect(normalizePasskeyName('x'.repeat(150))).toHaveLength(100);
    });
});

describe('resolveWebAuthnRelyingParty', () => {
    it('uses the host and origin of API_FRONTEND_URL by default', () => {
        expect(
            resolveWebAuthnRelyingParty({
                API_FRONTEND_URL: 'https://app.example.com/some/path',
            }),
        ).toEqual({
            rpName: 'Kodus',
            rpID: 'app.example.com',
            origin: 'https://app.example.com',
        });
    });

    it('accepts a parent domain as the RP ID', () => {
        expect(
            resolveWebAuthnRelyingParty({
                API_FRONTEND_URL: 'https://app.example.com',
                API_WEBAUTHN_RP_ID: 'example.com',
            }).rpID,
        ).toBe('example.com');
    });

    it('rejects an RP ID the browser would refuse', () => {
        expect(() =>
            resolveWebAuthnRelyingParty({
                API_FRONTEND_URL: 'https://app.example.com',
                API_WEBAUTHN_RP_ID: 'evil.com',
            }),
        ).toThrow(/parent domain/);
    });

    it('needs a frontend URL', () => {
        expect(() => resolveWebAuthnRelyingParty({})).toThrow(
            /API_FRONTEND_URL/,
        );
    });

    it('keeps the port in a local origin', () => {
        expect(
            resolveWebAuthnRelyingParty({
                API_FRONTEND_URL: 'http://localhost:3010',
            }),
        ).toEqual({
            rpName: 'Kodus',
            rpID: 'localhost',
            origin: 'http://localhost:3010',
        });
    });
});
