import { Column, Entity, Index } from 'typeorm';

import { CoreModel } from '@libs/core/infrastructure/repositories/model/typeOrm';
import type { WebAuthnChallengePurpose } from '@libs/identity/domain/passkey/interfaces/passkey.interface';

/**
 * A challenge the API handed to the browser for one passkey ceremony. It is
 * consumed once, by the verify call that answers it, and expires in minutes.
 */
@Entity('webauthn_challenges')
@Index('UQ_webauthn_challenges_challenge', ['challenge'], { unique: true })
@Index('IDX_webauthn_challenges_expires', ['expiresAt'])
export class WebAuthnChallengeModel extends CoreModel {
    @Column({ type: 'varchar', length: 128 })
    challenge: string;

    @Column({ type: 'varchar', length: 16 })
    purpose: WebAuthnChallengePurpose;

    /** Set for registration: the signed-in user adding a passkey. */
    @Column({ type: 'uuid', nullable: true, name: 'user_id' })
    userId?: string | null;

    @Column({ type: 'timestamp', name: 'expires_at' })
    expiresAt: Date;

    @Column({ type: 'timestamp', nullable: true, name: 'consumed_at' })
    consumedAt?: Date | null;
}
