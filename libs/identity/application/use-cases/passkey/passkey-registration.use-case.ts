import { BadRequestException, Injectable } from '@nestjs/common';
import type { RegistrationResponseJSON } from '@simplewebauthn/server';

import { IUseCase } from '@libs/core/domain/interfaces/use-case.interface';
import { PasskeyService } from '@libs/identity/infrastructure/adapters/services/auth/passkey.service';

type SignedInUser = { uuid?: string; email?: string };

const requireUser = (user: SignedInUser) => {
    if (!user?.uuid || !user?.email) {
        throw new BadRequestException('Authenticated user required');
    }
    return { uuid: user.uuid, email: user.email };
};

/** Options for the browser to create a passkey for the signed-in user. */
@Injectable()
export class StartPasskeyRegistrationUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute(user: SignedInUser) {
        return this.passkeyService.startRegistration(requireUser(user));
    }
}

/** Verifies the new passkey and saves it on the signed-in user's account. */
@Injectable()
export class FinishPasskeyRegistrationUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute(
        user: SignedInUser,
        response: RegistrationResponseJSON,
        name?: string,
    ) {
        return this.passkeyService.finishRegistration(
            requireUser(user),
            response,
            name,
        );
    }
}
