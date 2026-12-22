import { BadRequestException, Injectable } from '@nestjs/common';

import { IUseCase } from '@libs/core/domain/interfaces/use-case.interface';
import { PasskeyService } from '@libs/identity/infrastructure/adapters/services/auth/passkey.service';

const requireUserId = (user: { uuid?: string }) => {
    if (!user?.uuid) {
        throw new BadRequestException('Authenticated user required');
    }
    return user.uuid;
};

@Injectable()
export class ListPasskeysUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute(user: { uuid?: string }) {
        return this.passkeyService.list(requireUserId(user));
    }
}

@Injectable()
export class RenamePasskeyUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute(user: { uuid?: string }, passkeyId: string, name: string) {
        await this.passkeyService.rename(requireUserId(user), passkeyId, name);
        return { renamed: true };
    }
}

@Injectable()
export class DeletePasskeyUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute(user: { uuid?: string }, passkeyId: string) {
        await this.passkeyService.remove(requireUserId(user), passkeyId);
        return { deleted: true };
    }
}
