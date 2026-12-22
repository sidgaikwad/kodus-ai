import { Column, Entity, Index, JoinColumn, ManyToOne } from 'typeorm';

import { CoreModel } from '@libs/core/infrastructure/repositories/model/typeOrm';
import type { UserModel } from './user.model';

/**
 * A passkey a user registered: the public half of a WebAuthn credential.
 * The private key never leaves the user's device or password manager.
 */
@Entity('user_passkeys')
@Index('UQ_user_passkeys_credential_id', ['credentialId'], { unique: true })
@Index('IDX_user_passkeys_user', ['user'])
export class UserPasskeyModel extends CoreModel {
    @ManyToOne('UserModel', { nullable: false, onDelete: 'CASCADE' })
    @JoinColumn({ name: 'user_id', referencedColumnName: 'uuid' })
    user: UserModel;

    /** base64url credential ID, as the authenticator reports it. */
    @Column({ type: 'varchar', length: 1024, name: 'credential_id' })
    credentialId: string;

    @Column({ type: 'bytea', name: 'public_key' })
    publicKey: Buffer;

    /** Signature counter; a value that goes backwards means a cloned key. */
    @Column({
        type: 'bigint',
        default: 0,
        transformer: {
            to: (value: number) => value,
            from: (value: string | number) => Number(value),
        },
    })
    counter: number;

    @Column({ type: 'jsonb', nullable: true })
    transports?: string[] | null;

    /** `singleDevice` or `multiDevice` (synced, e.g. iCloud Keychain). */
    @Column({ type: 'varchar', length: 32, name: 'device_type' })
    deviceType: string;

    @Column({ type: 'boolean', default: false, name: 'backed_up' })
    backedUp: boolean;

    @Column({ type: 'varchar', length: 100 })
    name: string;

    @Column({ type: 'timestamp', nullable: true, name: 'last_used_at' })
    lastUsedAt?: Date | null;
}
