import type {
    CreateUserPasskey,
    IUserPasskey,
} from '../interfaces/passkey.interface';

export const USER_PASSKEY_REPOSITORY_TOKEN = Symbol('UserPasskeyRepository');

export interface IUserPasskeyRepository {
    create(input: CreateUserPasskey): Promise<IUserPasskey>;
    findByCredentialId(credentialId: string): Promise<IUserPasskey | null>;
    listByUser(userId: string): Promise<IUserPasskey[]>;
    countByUser(userId: string): Promise<number>;
    /** Stores the counter the authenticator reported and when it was used. */
    recordUse(uuid: string, counter: number, usedAt: Date): Promise<void>;
    /** Renames one of the user's passkeys; false when it is not theirs. */
    rename(uuid: string, userId: string, name: string): Promise<boolean>;
    /** Deletes one of the user's passkeys; false when it is not theirs. */
    delete(uuid: string, userId: string): Promise<boolean>;
}
