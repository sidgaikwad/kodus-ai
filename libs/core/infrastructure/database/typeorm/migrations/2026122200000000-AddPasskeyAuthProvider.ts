import type { MigrationInterface, QueryRunner } from 'typeorm';

/**
 * A session opened by signing in with a passkey is stored in `auth` like any
 * other, with `passkey` as its provider.
 */
export class AddPasskeyAuthProvider2026122200000000 implements MigrationInterface {
    name = 'AddPasskeyAuthProvider2026122200000000';

    public async up(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(
            `ALTER TYPE "public"."auth_authprovider_enum" ADD VALUE IF NOT EXISTS 'passkey'`,
        );
    }

    // Postgres cannot drop one value from an enum, so the type is rebuilt
    // without it. Passkey sessions are deleted first: their users sign in again.
    public async down(queryRunner: QueryRunner): Promise<void> {
        await queryRunner.query(
            `DELETE FROM "auth" WHERE "authProvider" = 'passkey'`,
        );
        await queryRunner.query(
            `ALTER TYPE "public"."auth_authprovider_enum" RENAME TO "auth_authprovider_enum_old"`,
        );
        await queryRunner.query(
            `CREATE TYPE "public"."auth_authprovider_enum" AS ENUM('credentials', 'google', 'github', 'gitlab', 'sso')`,
        );
        await queryRunner.query(
            `ALTER TABLE "auth" ALTER COLUMN "authProvider" DROP DEFAULT`,
        );
        await queryRunner.query(
            `ALTER TABLE "auth" ALTER COLUMN "authProvider" TYPE "public"."auth_authprovider_enum" USING "authProvider"::"text"::"public"."auth_authprovider_enum"`,
        );
        await queryRunner.query(
            `ALTER TABLE "auth" ALTER COLUMN "authProvider" SET DEFAULT 'credentials'`,
        );
        await queryRunner.query(
            `DROP TYPE "public"."auth_authprovider_enum_old"`,
        );
    }
}
