import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { LessThan, Repository } from 'typeorm';

import { IWebAuthnChallengeRepository } from '@libs/identity/domain/passkey/contracts/webauthn-challenge.repository.contract';
import {
    CreateWebAuthnChallenge,
    IWebAuthnChallenge,
    WebAuthnChallengePurpose,
} from '@libs/identity/domain/passkey/interfaces/passkey.interface';

import { WebAuthnChallengeModel } from './schemas/webauthn-challenge.model';

@Injectable()
export class WebAuthnChallengeRepository
    implements IWebAuthnChallengeRepository
{
    constructor(
        @InjectRepository(WebAuthnChallengeModel)
        private readonly repo: Repository<WebAuthnChallengeModel>,
    ) {}

    async create(input: CreateWebAuthnChallenge): Promise<void> {
        await this.repo.insert({
            challenge: input.challenge,
            purpose: input.purpose,
            userId: input.userId ?? null,
            expiresAt: input.expiresAt,
        });
    }

    async consume(
        challenge: string,
        purpose: WebAuthnChallengePurpose,
        now: Date,
    ): Promise<IWebAuthnChallenge | null> {
        const result = await this.repo
            .createQueryBuilder()
            .update(WebAuthnChallengeModel)
            .set({ consumedAt: now })
            .where('"challenge" = :challenge', { challenge })
            .andWhere('"purpose" = :purpose', { purpose })
            .andWhere('"consumed_at" IS NULL')
            .andWhere('"expires_at" > :now', { now })
            .returning('*')
            .execute();

        const row = (result.raw as Array<Record<string, unknown>>)?.[0];
        if (!row) return null;

        return {
            uuid: String(row.uuid),
            challenge: String(row.challenge),
            purpose: row.purpose as WebAuthnChallengePurpose,
            userId: (row.user_id as string | null) ?? null,
            expiresAt: new Date(row.expires_at as string),
        };
    }

    async deleteExpired(before: Date): Promise<number> {
        const result = await this.repo.delete({ expiresAt: LessThan(before) });
        return result.affected ?? 0;
    }
}
