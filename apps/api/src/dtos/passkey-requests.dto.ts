import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import type {
    AuthenticationResponseJSON,
    RegistrationResponseJSON,
} from '@simplewebauthn/server';
import {
    IsNotEmpty,
    IsObject,
    IsOptional,
    IsString,
    MaxLength,
} from 'class-validator';

export const PASSKEY_NAME_MAX_LENGTH = 100;

export class PasskeySignInVerifyRequestDto {
    @ApiProperty({
        type: 'object',
        additionalProperties: true,
        description:
            'The credential from navigator.credentials.get(), as @simplewebauthn/browser startAuthentication() returns it.',
    })
    @IsObject()
    response: AuthenticationResponseJSON;
}

export class PasskeyRegistrationVerifyRequestDto {
    @ApiProperty({
        type: 'object',
        additionalProperties: true,
        description:
            'The credential from navigator.credentials.create(), as @simplewebauthn/browser startRegistration() returns it.',
    })
    @IsObject()
    response: RegistrationResponseJSON;

    @ApiPropertyOptional({ example: 'MacBook Touch ID' })
    @IsOptional()
    @IsString()
    @MaxLength(PASSKEY_NAME_MAX_LENGTH)
    name?: string;
}

export class RenamePasskeyRequestDto {
    @ApiProperty({ example: 'Work laptop' })
    @IsString()
    @IsNotEmpty()
    @MaxLength(PASSKEY_NAME_MAX_LENGTH)
    name: string;
}
