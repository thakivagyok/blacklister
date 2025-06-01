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
