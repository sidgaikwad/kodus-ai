import {
    BadRequestException,
    ConflictException,
    Inject,
    Injectable,
    NotFoundException,
    UnauthorizedException,
} from '@nestjs/common';
import {
    generateAuthenticationOptions,
    generateRegistrationOptions,
    verifyAuthenticationResponse,
    verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
    AuthenticationResponseJSON,
    PublicKeyCredentialCreationOptionsJSON,
    PublicKeyCredentialRequestOptionsJSON,
    RegistrationResponseJSON,
} from '@simplewebauthn/server';

import {
    IUserPasskeyRepository,
    USER_PASSKEY_REPOSITORY_TOKEN,
} from '@libs/identity/domain/passkey/contracts/user-passkey.repository.contract';
import {
    IWebAuthnChallengeRepository,
    WEBAUTHN_CHALLENGE_REPOSITORY_TOKEN,
} from '@libs/identity/domain/passkey/contracts/webauthn-challenge.repository.contract';
import { IUserPasskey } from '@libs/identity/domain/passkey/interfaces/passkey.interface';

import { resolveWebAuthnRelyingParty } from './webauthn-config';

/** How long the browser has to answer a challenge. */
export const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const MAX_PASSKEYS_PER_USER = 20;
export const PASSKEY_NAME_MAX_LENGTH = 100;
const DEFAULT_PASSKEY_NAME = 'Passkey';

/** What the web shows for a passkey; never the key material. */
export interface PasskeySummary {
    id: string;
    name: string;
    deviceType: string;
    backedUp: boolean;
    createdAt: Date;
    lastUsedAt: Date | null;
}

export const toPasskeySummary = (passkey: IUserPasskey): PasskeySummary => ({
    id: passkey.uuid,
    name: passkey.name,
    deviceType: passkey.deviceType,
    backedUp: passkey.backedUp,
    createdAt: passkey.createdAt,
    lastUsedAt: passkey.lastUsedAt,
});

export function normalizePasskeyName(name?: string | null): string {
    const clean = String(name ?? '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, PASSKEY_NAME_MAX_LENGTH);
    return clean || DEFAULT_PASSKEY_NAME;
}

/** The challenge the browser signed, read from its clientDataJSON. */
export function challengeFromResponse(response: {
    response?: { clientDataJSON?: unknown };
}): string | null {
    const clientDataJSON = response?.response?.clientDataJSON;
    if (typeof clientDataJSON !== 'string' || !clientDataJSON) return null;
    try {
        const data = JSON.parse(
            Buffer.from(clientDataJSON, 'base64url').toString('utf8'),
        );
        return typeof data?.challenge === 'string' ? data.challenge : null;
    } catch {
        return null;
    }
}

const userHandleFor = (userId: string) => new TextEncoder().encode(userId);

/**
 * The WebAuthn ceremonies behind passkey sign-in. Every challenge is stored,
 * answered once and expires in minutes; user verification (device PIN or
 * biometrics) is required, so a passkey alone is a full sign-in.
 */
@Injectable()
export class PasskeyService {
    constructor(
        @Inject(USER_PASSKEY_REPOSITORY_TOKEN)
        private readonly passkeys: IUserPasskeyRepository,
        @Inject(WEBAUTHN_CHALLENGE_REPOSITORY_TOKEN)
        private readonly challenges: IWebAuthnChallengeRepository,
    ) {}

    async startRegistration(user: {
        uuid: string;
        email: string;
    }): Promise<PublicKeyCredentialCreationOptionsJSON> {
        const existing = await this.passkeys.listByUser(user.uuid);
        if (existing.length >= MAX_PASSKEYS_PER_USER) {
            throw new BadRequestException('api.passkeys.limit_reached');
        }

        const rp = resolveWebAuthnRelyingParty();
        const options = await generateRegistrationOptions({
            rpName: rp.rpName,
            rpID: rp.rpID,
            userName: user.email,
            userDisplayName: user.email,
            userID: userHandleFor(user.uuid),
            timeout: WEBAUTHN_CHALLENGE_TTL_MS,
            attestationType: 'none',
            excludeCredentials: existing.map((p) => ({
                id: p.credentialId,
                transports: p.transports,
            })),
            authenticatorSelection: {
                residentKey: 'required',
                userVerification: 'required',
            },
        });

        await this.storeChallenge(options.challenge, 'registration', user.uuid);
        return options;
    }

    async finishRegistration(
        user: { uuid: string },
        response: RegistrationResponseJSON,
        name?: string,
    ): Promise<PasskeySummary> {
        const challenge = challengeFromResponse(response);
        if (!challenge) {
            throw new BadRequestException('api.passkeys.invalid_response');
        }

        const stored = await this.challenges.consume(
            challenge,
            'registration',
            new Date(),
        );
        if (!stored || stored.userId !== user.uuid) {
            throw new BadRequestException('api.passkeys.challenge_expired');
        }

        const rp = resolveWebAuthnRelyingParty();
        let verification: Awaited<
            ReturnType<typeof verifyRegistrationResponse>
        >;
        try {
            verification = await verifyRegistrationResponse({
                response,
                expectedChallenge: stored.challenge,
                expectedOrigin: rp.origin,
                expectedRPID: rp.rpID,
                requireUserVerification: true,
            });
        } catch {
            throw new BadRequestException('api.passkeys.verification_failed');
        }
        if (!verification.verified) {
            throw new BadRequestException('api.passkeys.verification_failed');
        }

        const { credential, credentialDeviceType, credentialBackedUp } =
            verification.registrationInfo;

        if (await this.passkeys.findByCredentialId(credential.id)) {
            throw new ConflictException('api.passkeys.already_registered');
        }
        if (
            (await this.passkeys.countByUser(user.uuid)) >=
            MAX_PASSKEYS_PER_USER
        ) {
            throw new BadRequestException('api.passkeys.limit_reached');
        }

        const created = await this.passkeys.create({
            userId: user.uuid,
            credentialId: credential.id,
            publicKey: credential.publicKey,
            counter: credential.counter,
            transports: credential.transports ?? [],
            deviceType: credentialDeviceType,
            backedUp: credentialBackedUp,
            name: normalizePasskeyName(name),
        });
        return toPasskeySummary(created);
    }

    /**
     * Sign-in options carry no user: the browser offers the passkeys it holds
     * for this site, and the one chosen says whose account it is.
     */
    async startAuthentication(): Promise<PublicKeyCredentialRequestOptionsJSON> {
        const rp = resolveWebAuthnRelyingParty();
        const options = await generateAuthenticationOptions({
            rpID: rp.rpID,
            timeout: WEBAUTHN_CHALLENGE_TTL_MS,
            userVerification: 'required',
        });
        await this.storeChallenge(options.challenge, 'authentication', null);
        return options;
    }

    /**
     * Verifies a sign-in and returns the passkey used, with its owner. Every
     * failure is the same 401, so a caller learns nothing about which check
     * refused it.
     */
    async finishAuthentication(
        response: AuthenticationResponseJSON,
    ): Promise<IUserPasskey> {
        const refuse = () =>
            new UnauthorizedException('api.users.unauthorized');

        const challenge = challengeFromResponse(response);
        if (!challenge || typeof response?.id !== 'string') throw refuse();

        const now = new Date();
        const stored = await this.challenges.consume(
            challenge,
            'authentication',
            now,
        );
        if (!stored) throw refuse();

        const passkey = await this.passkeys.findByCredentialId(response.id);
        if (!passkey?.userId) throw refuse();

        const userHandle = response.response?.userHandle;
        if (
            userHandle &&
            Buffer.from(userHandle, 'base64url').toString('utf8') !==
                passkey.userId
        ) {
            throw refuse();
        }

        const rp = resolveWebAuthnRelyingParty();
        let verification: Awaited<
            ReturnType<typeof verifyAuthenticationResponse>
        >;
        try {
            verification = await verifyAuthenticationResponse({
                response,
                expectedChallenge: stored.challenge,
                expectedOrigin: rp.origin,
                expectedRPID: rp.rpID,
                credential: {
                    id: passkey.credentialId,
                    publicKey: passkey.publicKey,
                    counter: passkey.counter,
                    transports: passkey.transports,
                },
                requireUserVerification: true,
            });
        } catch {
            // Includes a counter that went backwards: a cloned authenticator.
            throw refuse();
        }
        if (!verification.verified) throw refuse();

        await this.passkeys.recordUse(
            passkey.uuid,
            verification.authenticationInfo.newCounter,
            now,
        );
        return passkey;
    }

    async list(userId: string): Promise<PasskeySummary[]> {
        const passkeys = await this.passkeys.listByUser(userId);
        return passkeys.map(toPasskeySummary);
    }

    async rename(userId: string, passkeyId: string, name: string) {
        const renamed = await this.passkeys.rename(
            passkeyId,
            userId,
            normalizePasskeyName(name),
        );
        if (!renamed) throw new NotFoundException('api.passkeys.not_found');
    }

    async remove(userId: string, passkeyId: string) {
        const removed = await this.passkeys.delete(passkeyId, userId);
        if (!removed) throw new NotFoundException('api.passkeys.not_found');
    }

    private async storeChallenge(
        challenge: string,
        purpose: 'registration' | 'authentication',
        userId: string | null,
    ) {
        const now = Date.now();
        await this.challenges.create({
            challenge,
            purpose,
            userId,
            expiresAt: new Date(now + WEBAUTHN_CHALLENGE_TTL_MS),
        });
        // Housekeeping: drop challenges that expired over an hour ago.
        void this.challenges
            .deleteExpired(new Date(now - 60 * 60 * 1000))
            .catch(() => undefined);
    }
}
