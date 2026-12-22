import { UnauthorizedException } from '@nestjs/common';

import { AuthProvider } from '@libs/core/domain/enums/auth-provider.enum';

import { FinishPasskeySignInUseCase } from './passkey-sign-in.use-case';

describe('FinishPasskeySignInUseCase', () => {
    const response = { id: 'cred-1' } as any;

    const makeDeps = () => {
        const passkeyService = {
            finishAuthentication: jest.fn().mockResolvedValue({
                uuid: 'pk-1',
                userId: 'user-1',
                userEmail: 'dev@example.com',
            }),
        };
        const authService = {
            validateUser: jest.fn().mockResolvedValue({
                uuid: 'user-1',
                email: 'dev@example.com',
                organization: { uuid: 'org-1' },
            }),
            login: jest.fn().mockResolvedValue({
                accessToken: 'access',
                refreshToken: 'refresh',
            }),
        };
        const telemetry = {
            userLoggedIn: jest.fn().mockResolvedValue(undefined),
        };
        const useCase = new FinishPasskeySignInUseCase(
            passkeyService as any,
            authService as any,
            telemetry as any,
        );
        return { useCase, passkeyService, authService, telemetry };
    };

    it('signs in the passkey owner with the passkey provider', async () => {
        const { useCase, authService, telemetry } = makeDeps();

        await expect(useCase.execute(response)).resolves.toEqual({
            accessToken: 'access',
            refreshToken: 'refresh',
        });

        expect(authService.validateUser).toHaveBeenCalledWith({
            email: 'dev@example.com',
        });
        expect(authService.login).toHaveBeenCalledWith(
            expect.objectContaining({ uuid: 'user-1' }),
            AuthProvider.PASSKEY,
        );
        expect(telemetry.userLoggedIn).toHaveBeenCalledWith(
            expect.objectContaining({ userId: 'user-1', method: 'passkey' }),
        );
    });

    it('issues no tokens when the passkey is not verified', async () => {
        const { useCase, passkeyService, authService } = makeDeps();
        passkeyService.finishAuthentication.mockRejectedValue(
            new UnauthorizedException(),
        );

        await expect(useCase.execute(response)).rejects.toBeInstanceOf(
            UnauthorizedException,
        );
        expect(authService.login).not.toHaveBeenCalled();
    });

    it('issues no tokens when the email now belongs to another account', async () => {
        const { useCase, authService } = makeDeps();
        authService.validateUser.mockResolvedValue({ uuid: 'user-2' });

        await expect(useCase.execute(response)).rejects.toBeInstanceOf(
            UnauthorizedException,
        );
        expect(authService.login).not.toHaveBeenCalled();
    });

    it('answers a disabled account with the same 401', async () => {
        const { useCase, authService } = makeDeps();
        authService.login.mockRejectedValue(
            new UnauthorizedException('api.users.unauthorized'),
        );

        await expect(useCase.execute(response)).rejects.toBeInstanceOf(
            UnauthorizedException,
        );
    });
});
