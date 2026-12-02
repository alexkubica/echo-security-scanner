CREATE TABLE "scan_targets" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"image_id" uuid NOT NULL,
	"platform" text NOT NULL,
	"next_scan_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
DROP INDEX "scan_runs_latest_idx";--> statement-breakpoint
DROP INDEX "scan_runs_one_running_idx";--> statement-breakpoint
ALTER TABLE "scan_runs" ADD COLUMN "job_id" uuid;--> statement-breakpoint
ALTER TABLE "scan_runs" ADD COLUMN "job_attempt" integer;--> statement-breakpoint
ALTER TABLE "scan_targets" ADD CONSTRAINT "scan_targets_image_id_images_id_fk" FOREIGN KEY ("image_id") REFERENCES "public"."images"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "scan_targets_image_platform_idx" ON "scan_targets" USING btree ("image_id","platform");--> statement-breakpoint
-- Preserve every previously scanned platform and the default target for unscanned images.
INSERT INTO "scan_targets" ("image_id", "platform", "next_scan_at")
SELECT DISTINCT i.id, s.platform, i.next_scan_at FROM images i JOIN scan_runs s ON s.image_id = i.id
ON CONFLICT DO NOTHING;
--> statement-breakpoint
INSERT INTO "scan_targets" ("image_id", "platform", "next_scan_at")
SELECT id, 'linux/amd64', next_scan_at FROM images
ON CONFLICT DO NOTHING;
--> statement-breakpoint
-- Stop the old worker before upgrading. Its unfinished work has no queue owner.
UPDATE scan_runs SET status = 'failed', finished_at = now(), error = 'Interrupted by managed-worker upgrade'
WHERE status = 'running';
--> statement-breakpoint
ALTER TABLE "scan_runs" ADD CONSTRAINT "scan_runs_target_fk" FOREIGN KEY ("image_id","platform") REFERENCES "public"."scan_targets"("image_id","platform") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "scan_runs_job_attempt_idx" ON "scan_runs" USING btree ("job_id","job_attempt");--> statement-breakpoint
CREATE INDEX "scan_runs_latest_idx" ON "scan_runs" USING btree ("image_id","platform","started_at");--> statement-breakpoint
CREATE UNIQUE INDEX "scan_runs_one_running_idx" ON "scan_runs" USING btree ("image_id","platform") WHERE "scan_runs"."status" = 'running';--> statement-breakpoint
ALTER TABLE "images" DROP COLUMN "next_scan_at";