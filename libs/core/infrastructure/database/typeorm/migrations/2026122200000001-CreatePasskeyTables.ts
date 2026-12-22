import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * Passkey sign-in: the credentials users register (`user_passkeys`) and the
 * single-use challenges of each registration or sign-in (`webauthn_challenges`).
 */
export class CreatePasskeyTables2026122200000001 implements MigrationInterface {
    name = 'CreatePasskeyTables2026122200000001';

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`
            CREATE TABLE IF NOT EXISTS "user_passkeys" (
                "uuid" uuid NOT NULL DEFAULT uuid_generate_v4(),
                "user_id" uuid NOT NULL,
                "credential_id" varchar(1024) NOT NULL,
                "public_key" bytea NOT NULL,
                "counter" bigint NOT NULL DEFAULT 0,
                "transports" jsonb,
                "device_type" varchar(32) NOT NULL,
                "backed_up" boolean NOT NULL DEFAULT false,
                "name" varchar(100) NOT NULL,
                "last_used_at" timestamp,
                "createdAt" timestamp NOT NULL DEFAULT now(),
                "updatedAt" timestamp NOT NULL DEFAULT now(),
                CONSTRAINT "PK_user_passkeys_uuid" PRIMARY KEY ("uuid"),
                CONSTRAINT "FK_user_passkeys_user" FOREIGN KEY ("user_id")
                    REFERENCES "users"("uuid") ON DELETE CASCADE
            )
        `);
        await queryRunner.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS "UQ_user_passkeys_credential_id"
            ON "user_passkeys" ("credential_id")
        `);
        await queryRunner.query(`
            CREATE INDEX IF NOT EXISTS "IDX_user_passkeys_user"
            ON "user_passkeys" ("user_id")
        `);

        await queryRunner.query(`
            CREATE TABLE IF NOT EXISTS "webauthn_challenges" (
                "uuid" uuid NOT NULL DEFAULT uuid_generate_v4(),
                "challenge" varchar(128) NOT NULL,
                "purpose" varchar(16) NOT NULL,
                "user_id" uuid,
                "expires_at" timestamp NOT NULL,
                "consumed_at" timestamp,
                "createdAt" timestamp NOT NULL DEFAULT now(),
                "updatedAt" timestamp NOT NULL DEFAULT now(),
                CONSTRAINT "PK_webauthn_challenges_uuid" PRIMARY KEY ("uuid")
            )
        `);
        await queryRunner.query(`
            CREATE UNIQUE INDEX IF NOT EXISTS "UQ_webauthn_challenges_challenge"
            ON "webauthn_challenges" ("challenge")
        `);
        await queryRunner.query(`
            CREATE INDEX IF NOT EXISTS "IDX_webauthn_challenges_expires"
            ON "webauthn_challenges" ("expires_at")
        `);
    }

    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(`DROP TABLE IF EXISTS "webauthn_challenges"`);
        await queryRunner.query(`DROP TABLE IF EXISTS "user_passkeys"`);
    }
}
