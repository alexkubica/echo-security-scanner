CREATE TYPE "public"."scan_status" AS ENUM('running', 'succeeded', 'failed');--> statement-breakpoint
CREATE TYPE "public"."severity" AS ENUM('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL');--> statement-breakpoint
CREATE TABLE "cves" (
	"id" text PRIMARY KEY NOT NULL,
	"title" text NOT NULL,
	"description" text NOT NULL
);
--> statement-breakpoint
CREATE TABLE "findings" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"scan_id" uuid NOT NULL,
	"cve_id" text NOT NULL,
	"package_name" text NOT NULL,
	"installed_version" text NOT NULL,
	"fixed_version" text,
	"ecosystem" text NOT NULL,
	"target" text NOT NULL,
	"package_identity" text NOT NULL,
	"severity" "severity" NOT NULL,
	"severity_source" text
);
--> statement-breakpoint
CREATE TABLE "images" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"name" text NOT NULL,
	"tag" text NOT NULL,
	"next_scan_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE TABLE "scan_runs" (
	"id" uuid PRIMARY KEY DEFAULT gen_random_uuid() NOT NULL,
	"image_id" uuid NOT NULL,
	"status" "scan_status" DEFAULT 'running' NOT NULL,
	"started_at" timestamp with time zone DEFAULT now() NOT NULL,
	"finished_at" timestamp with time zone,
	"error" text,
	"image_digest" text,
	"platform" text NOT NULL,
	CONSTRAINT "scan_runs_completion_check" CHECK (("scan_runs"."status" = 'running' AND "scan_runs"."finished_at" IS NULL) OR ("scan_runs"."status" <> 'running' AND "scan_runs"."finished_at" IS NOT NULL))
);
--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_scan_id_scan_runs_id_fk" FOREIGN KEY ("scan_id") REFERENCES "public"."scan_runs"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "findings" ADD CONSTRAINT "findings_cve_id_cves_id_fk" FOREIGN KEY ("cve_id") REFERENCES "public"."cves"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
ALTER TABLE "scan_runs" ADD CONSTRAINT "scan_runs_image_id_images_id_fk" FOREIGN KEY ("image_id") REFERENCES "public"."images"("id") ON DELETE no action ON UPDATE no action;--> statement-breakpoint
CREATE UNIQUE INDEX "findings_occurrence_idx" ON "findings" USING btree ("scan_id","cve_id","ecosystem","target","package_identity");--> statement-breakpoint
CREATE INDEX "findings_cve_idx" ON "findings" USING btree ("cve_id");--> statement-breakpoint
CREATE UNIQUE INDEX "images_reference_idx" ON "images" USING btree ("name","tag");--> statement-breakpoint
CREATE INDEX "scan_runs_latest_idx" ON "scan_runs" USING btree ("image_id","started_at");--> statement-breakpoint
CREATE UNIQUE INDEX "scan_runs_one_running_idx" ON "scan_runs" USING btree ("image_id") WHERE "scan_runs"."status" = 'running';