import 'reflect-metadata';

import { BadRequestException, ValidationPipe } from '@nestjs/common';

import { PasskeyController } from '../../controllers/passkey.controller';
import { API_VALIDATION_PIPE_OPTIONS } from '../../utils/api-validation-pipe';
import {
    PasskeyRegistrationVerifyRequestDto,
    PasskeySignInVerifyRequestDto,
    RenamePasskeyRequestDto,
} from '../passkey-requests.dto';

const pipe = new ValidationPipe(API_VALIDATION_PIPE_OPTIONS);
const run = (metatype: new () => unknown, value: unknown) =>
    pipe.transform(value, { type: 'body', metatype });

const signInResponse = {
    id: 'cred-1',
    rawId: 'cred-1',
    type: 'public-key',
    response: {
        clientDataJSON: 'eyJ9',
        authenticatorData: 'AAAA',
        signature: 'BBBB',
        userHandle: 'dXNlcg',
    },
    clientExtensionResults: {},
};

describe('passkey request DTOs', () => {
    it('keeps the whole WebAuthn response under the strict global pipe', async () => {
        const body = (await run(PasskeySignInVerifyRequestDto, {
            response: signInResponse,
        })) as PasskeySignInVerifyRequestDto;

        expect(body.response).toEqual(signInResponse);
    });

    it('rejects a missing or non-object response', async () => {
        await expect(
            run(PasskeySignInVerifyRequestDto, {}),
        ).rejects.toBeInstanceOf(BadRequestException);
        await expect(
            run(PasskeySignInVerifyRequestDto, { response: 'nope' }),
        ).rejects.toBeInstanceOf(BadRequestException);
    });

    it('rejects unknown top-level fields', async () => {
        await expect(
            run(PasskeySignInVerifyRequestDto, {
                response: signInResponse,
                userId: 'someone',
            }),
        ).rejects.toBeInstanceOf(BadRequestException);
    });

    it('caps passkey names at 100 characters', async () => {
        await expect(
            run(RenamePasskeyRequestDto, { name: 'x'.repeat(101) }),
        ).rejects.toBeInstanceOf(BadRequestException);
        await expect(
            run(PasskeyRegistrationVerifyRequestDto, {
                response: { id: 'a' },
                name: 'x'.repeat(101),
            }),
        ).rejects.toBeInstanceOf(BadRequestException);
        await expect(
            run(RenamePasskeyRequestDto, { name: '' }),
        ).rejects.toBeInstanceOf(BadRequestException);
    });

    it.each([
        ['signInVerify', PasskeySignInVerifyRequestDto],
        ['registrationVerify', PasskeyRegistrationVerifyRequestDto],
    ])('types %s with a validated DTO', (method, dto) => {
        expect(
            Reflect.getMetadata(
                'design:paramtypes',
                PasskeyController.prototype,
                method,
            )?.[0],
        ).toBe(dto);
    });
});
