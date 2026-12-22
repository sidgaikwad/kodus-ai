import { Inject, Injectable, UnauthorizedException } from '@nestjs/common';
import type { AuthenticationResponseJSON } from '@simplewebauthn/server';

import { AuthProvider } from '@libs/core/domain/enums/auth-provider.enum';
import { IUseCase } from '@libs/core/domain/interfaces/use-case.interface';
import {
    AUTH_SERVICE_TOKEN,
    IAuthService,
} from '@libs/identity/domain/auth/contracts/auth.service.contracts';
import { PasskeyService } from '@libs/identity/infrastructure/adapters/services/auth/passkey.service';
import { TelemetryService } from '@libs/telemetry/application/services/telemetry.service';

/** Options for the browser to offer the passkeys it holds for this site. */
@Injectable()
export class StartPasskeySignInUseCase implements IUseCase {
    constructor(private readonly passkeyService: PasskeyService) {}

    async execute() {
        return this.passkeyService.startAuthentication();
    }
}

/**
 * Signs in with a verified passkey. The account is loaded and signed in the
 * same way a password login does, so a disabled account is refused and the
 * tokens are the same; every failure is the same 401.
 */
@Injectable()
export class FinishPasskeySignInUseCase implements IUseCase {
    constructor(
        private readonly passkeyService: PasskeyService,
        @Inject(AUTH_SERVICE_TOKEN)
        private readonly authService: IAuthService,
        private readonly telemetry: TelemetryService,
    ) {}

    async execute(response: AuthenticationResponseJSON) {
        try {
            const passkey =
                await this.passkeyService.finishAuthentication(response);

            const user = await this.authService.validateUser({
                email: passkey.userEmail,
            });
            if (!user || user.uuid !== passkey.userId) {
                throw new UnauthorizedException('api.users.unauthorized');
            }

            const { accessToken, refreshToken } = await this.authService.login(
                user,
                AuthProvider.PASSKEY,
            );

            void this.telemetry.userLoggedIn({
                userId: user.uuid,
                organizationId: user.organization?.uuid,
                method: 'passkey',
            });

            return { accessToken, refreshToken };
        } catch {
            throw new UnauthorizedException('api.users.unauthorized');
        }
    }
}
