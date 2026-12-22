import {
    Body,
    Controller,
    Delete,
    Get,
    HttpCode,
    HttpStatus,
    Inject,
    Param,
    ParseUUIDPipe,
    Patch,
    Post,
} from '@nestjs/common';
import { REQUEST } from '@nestjs/core';
import {
    ApiBearerAuth,
    ApiOkResponse,
    ApiOperation,
    ApiTags,
} from '@nestjs/swagger';

import { UserRequest } from '@libs/core/infrastructure/config/types/http/user-request.type';
import {
    DeletePasskeyUseCase,
    ListPasskeysUseCase,
    RenamePasskeyUseCase,
} from '@libs/identity/application/use-cases/passkey/manage-passkeys.use-case';
import {
    FinishPasskeyRegistrationUseCase,
    StartPasskeyRegistrationUseCase,
} from '@libs/identity/application/use-cases/passkey/passkey-registration.use-case';
import {
    FinishPasskeySignInUseCase,
    StartPasskeySignInUseCase,
} from '@libs/identity/application/use-cases/passkey/passkey-sign-in.use-case';
import { Public } from '@libs/identity/infrastructure/adapters/services/auth/public.decorator';

import { ApiStandardResponses } from '../docs/api-standard-responses.decorator';
import { AuthTokensResponseDto } from '../dtos/auth-response.dto';
import {
    PasskeyRegistrationVerifyRequestDto,
    PasskeySignInVerifyRequestDto,
    RenamePasskeyRequestDto,
} from '../dtos/passkey-requests.dto';

/**
 * Passkey (WebAuthn) sign-in. Each ceremony is two calls: `options` hands
 * the browser a single-use challenge, `verify` checks what it signed.
 */
@ApiTags('Auth')
@ApiStandardResponses()
@Controller('auth/passkeys')
export class PasskeyController {
    constructor(
        private readonly startSignIn: StartPasskeySignInUseCase,
        private readonly finishSignIn: FinishPasskeySignInUseCase,
        private readonly startRegistration: StartPasskeyRegistrationUseCase,
        private readonly finishRegistration: FinishPasskeyRegistrationUseCase,
        private readonly listPasskeys: ListPasskeysUseCase,
        private readonly renamePasskey: RenamePasskeyUseCase,
        private readonly deletePasskey: DeletePasskeyUseCase,
        @Inject(REQUEST)
        private readonly request: UserRequest,
    ) {}

    @Post('sign-in/options')
    @Public()
    @HttpCode(HttpStatus.OK)
    @ApiOperation({
        summary: 'Start passkey sign-in',
        description:
            'Returns WebAuthn request options with a single-use challenge that expires in 5 minutes.',
    })
    async signInOptions() {
        return this.startSignIn.execute();
    }

    @Post('sign-in/verify')
    @Public()
    @HttpCode(HttpStatus.OK)
    @ApiOperation({
        summary: 'Finish passkey sign-in',
        description:
            'Verifies the signed challenge and returns access/refresh tokens, like /auth/login.',
    })
    @ApiOkResponse({ type: AuthTokensResponseDto })
    async signInVerify(@Body() body: PasskeySignInVerifyRequestDto) {
        return this.finishSignIn.execute(body.response);
    }

    @Post('registration/options')
    @ApiBearerAuth('jwt')
    @HttpCode(HttpStatus.OK)
    @ApiOperation({
        summary: 'Start adding a passkey',
        description:
            'Returns WebAuthn creation options for the signed-in user, excluding passkeys they already have.',
    })
    async registrationOptions() {
        return this.startRegistration.execute(this.request.user);
    }

    @Post('registration/verify')
    @ApiBearerAuth('jwt')
    @HttpCode(HttpStatus.OK)
    @ApiOperation({
        summary: 'Finish adding a passkey',
        description: 'Verifies the new credential and saves it.',
    })
    async registrationVerify(
        @Body() body: PasskeyRegistrationVerifyRequestDto,
    ) {
        return this.finishRegistration.execute(
            this.request.user,
            body.response,
            body.name,
        );
    }

    @Get()
    @ApiBearerAuth('jwt')
    @ApiOperation({ summary: "List the signed-in user's passkeys" })
    async list() {
        return this.listPasskeys.execute(this.request.user);
    }

    @Patch(':id')
    @ApiBearerAuth('jwt')
    @ApiOperation({ summary: 'Rename one of your passkeys' })
    async rename(
        @Param('id', new ParseUUIDPipe()) id: string,
        @Body() body: RenamePasskeyRequestDto,
    ) {
        return this.renamePasskey.execute(this.request.user, id, body.name);
    }

    @Delete(':id')
    @ApiBearerAuth('jwt')
    @ApiOperation({ summary: 'Remove one of your passkeys' })
    async remove(@Param('id', new ParseUUIDPipe()) id: string) {
        return this.deletePasskey.execute(this.request.user, id);
    }
}
