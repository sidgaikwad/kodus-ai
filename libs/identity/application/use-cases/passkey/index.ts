import {
    DeletePasskeyUseCase,
    ListPasskeysUseCase,
    RenamePasskeyUseCase,
} from './manage-passkeys.use-case';
import {
    FinishPasskeyRegistrationUseCase,
    StartPasskeyRegistrationUseCase,
} from './passkey-registration.use-case';
import {
    FinishPasskeySignInUseCase,
    StartPasskeySignInUseCase,
} from './passkey-sign-in.use-case';

export const PasskeyUseCases = [
    StartPasskeyRegistrationUseCase,
    FinishPasskeyRegistrationUseCase,
    StartPasskeySignInUseCase,
    FinishPasskeySignInUseCase,
    ListPasskeysUseCase,
    RenamePasskeyUseCase,
    DeletePasskeyUseCase,
];
