import { Injectable } from '@nestjs/common';
import { InjectRepository } from '@nestjs/typeorm';
import { FindOptionsSelect, Repository } from 'typeorm';

import { IUserPasskeyRepository } from '@libs/identity/domain/passkey/contracts/user-passkey.repository.contract';
import {
    CreateUserPasskey,
    IUserPasskey,
} from '@libs/identity/domain/passkey/interfaces/passkey.interface';

import { UserPasskeyModel } from './schemas/user-passkey.model';

// Only the owner's id and email come with a passkey, never the rest of the
// user row (password hash included).
const PASSKEY_SELECT: FindOptionsSelect<UserPasskeyModel> = {
    uuid: true,
    credentialId: true,
    publicKey: true,
    counter: true,
    transports: true,
    deviceType: true,
    backedUp: true,
    name: true,
    lastUsedAt: true,
    createdAt: true,
    user: { uuid: true, email: true },
};

@Injectable()
export class UserPasskeyRepository implements IUserPasskeyRepository {
    constructor(
        @InjectRepository(UserPasskeyModel)
        private readonly repo: Repository<UserPasskeyModel>,
    ) {}

    private toInterface(model: UserPasskeyModel): IUserPasskey {
        return {
            uuid: model.uuid,
            userId: model.user?.uuid,
            userEmail: model.user?.email,
            credentialId: model.credentialId,
            publicKey: Uint8Array.from(model.publicKey),
            counter: Number(model.counter ?? 0),
            transports: model.transports ?? [],
            deviceType: model.deviceType,
            backedUp: model.backedUp,
            name: model.name,
            lastUsedAt: model.lastUsedAt ?? null,
            createdAt: model.createdAt,
        };
    }

    async create(input: CreateUserPasskey): Promise<IUserPasskey> {
        const saved = await this.repo.save(
            this.repo.create({
                user: { uuid: input.userId } as UserPasskeyModel['user'],
                credentialId: input.credentialId,
                publicKey: Buffer.from(input.publicKey),
                counter: input.counter,
                transports: input.transports,
                deviceType: input.deviceType,
                backedUp: input.backedUp,
                name: input.name,
            }),
        );
        const created = await this.repo.findOne({
            where: { uuid: saved.uuid },
            relations: { user: true },
            select: PASSKEY_SELECT,
        });
        return this.toInterface(created);
    }

    async findByCredentialId(
        credentialId: string,
    ): Promise<IUserPasskey | null> {
        const model = await this.repo.findOne({
            where: { credentialId },
            relations: { user: true },
            select: PASSKEY_SELECT,
        });
        return model ? this.toInterface(model) : null;
    }

    async listByUser(userId: string): Promise<IUserPasskey[]> {
        const models = await this.repo.find({
            where: { user: { uuid: userId } },
            relations: { user: true },
            select: PASSKEY_SELECT,
            order: { createdAt: 'ASC' },
        });
        return models.map((m) => this.toInterface(m));
    }

    async countByUser(userId: string): Promise<number> {
        return this.repo.count({ where: { user: { uuid: userId } } });
    }

    async recordUse(
        uuid: string,
        counter: number,
        usedAt: Date,
    ): Promise<void> {
        await this.repo.update({ uuid }, { counter, lastUsedAt: usedAt });
    }

    async rename(uuid: string, userId: string, name: string): Promise<boolean> {
        const result = await this.repo
            .createQueryBuilder()
            .update(UserPasskeyModel)
            .set({ name })
            .where('"uuid" = :uuid AND "user_id" = :userId', { uuid, userId })
            .execute();
        return (result.affected ?? 0) > 0;
    }

    async delete(uuid: string, userId: string): Promise<boolean> {
        const result = await this.repo
            .createQueryBuilder()
            .delete()
            .from(UserPasskeyModel)
            .where('"uuid" = :uuid AND "user_id" = :userId', { uuid, userId })
            .execute();
        return (result.affected ?? 0) > 0;
    }
}
