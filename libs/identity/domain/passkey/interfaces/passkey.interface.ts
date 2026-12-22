export type WebAuthnChallengePurpose = 'registration' | 'authentication';

export interface IUserPasskey {
    uuid: string;
    userId: string;
    /** The owner's email, so a sign-in can load the account like a password login does. */
    userEmail: string;
    credentialId: string;
    publicKey: Uint8Array<ArrayBuffer>;
    counter: number;
    transports: string[];
    deviceType: string;
    backedUp: boolean;
    name: string;
    lastUsedAt: Date | null;
    createdAt: Date;
}

export interface CreateUserPasskey {
    userId: string;
    credentialId: string;
    publicKey: Uint8Array;
    counter: number;
    transports: string[];
    deviceType: string;
    backedUp: boolean;
    name: string;
}

export interface IWebAuthnChallenge {
    uuid: string;
    challenge: string;
    purpose: WebAuthnChallengePurpose;
    userId: string | null;
    expiresAt: Date;
}

export interface CreateWebAuthnChallenge {
    challenge: string;
    purpose: WebAuthnChallengePurpose;
    userId?: string | null;
    expiresAt: Date;
}
