import type {
    CreateWebAuthnChallenge,
    IWebAuthnChallenge,
    WebAuthnChallengePurpose,
} from '../interfaces/passkey.interface';

export const WEBAUTHN_CHALLENGE_REPOSITORY_TOKEN = Symbol(
    'WebAuthnChallengeRepository',
);

export interface IWebAuthnChallengeRepository {
    create(input: CreateWebAuthnChallenge): Promise<void>;
    /**
     * Marks the challenge consumed and returns it, in one statement, only if
     * it is unused, unexpired and for this purpose. A second call with the
     * same challenge returns null, so a response can never be replayed.
     */
    consume(
        challenge: string,
        purpose: WebAuthnChallengePurpose,
        now: Date,
    ): Promise<IWebAuthnChallenge | null>;
    deleteExpired(before: Date): Promise<number>;
}
