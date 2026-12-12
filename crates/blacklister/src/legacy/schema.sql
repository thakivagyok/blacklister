-- Schema of the NestJS/Prisma SQLite database (blacklist_status, blacklist_history), the
-- concatenation of prisma/migrations/*/migration.sql in order. Kept here so the legacy import
-- tests do not depend on the TypeScript tree, which is removed at cutover.

-- 20250530224711_init_blacklist_tables
-- CreateTable
CREATE TABLE "blacklist_status" (
    "ipAddress" TEXT NOT NULL PRIMARY KEY,
    "isListed" BOOLEAN NOT NULL DEFAULT false,
    "lastCheckedAt" DATETIME NOT NULL,
    "firstDetectedListingAt" DATETIME,
    "lastSeenListedAt" DATETIME
);

-- CreateTable
CREATE TABLE "blacklist_history" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ipAddress" TEXT NOT NULL,
    "rblDomain" TEXT NOT NULL,
    "checkTimestamp" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "status" TEXT NOT NULL,
    "aRecords" JSONB,
    "txtRecords" TEXT
);

-- CreateIndex
CREATE UNIQUE INDEX "blacklist_status_ipAddress_key" ON "blacklist_status"("ipAddress");

-- CreateIndex
CREATE INDEX "blacklist_history_ipAddress_checkTimestamp_idx" ON "blacklist_history"("ipAddress", "checkTimestamp");

-- 20250530230010_add_error_message_to_history
-- AlterTable
ALTER TABLE "blacklist_history" ADD COLUMN "errorMessage" TEXT;

