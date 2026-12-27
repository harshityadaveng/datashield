import { z } from "zod";
import path from "path";

export const positiveIntSchema = z.number().int().positive().max(1_000_000_000);

export const safeAbsolutePathSchema = z
  .string()
  .trim()
  .min(1)
  .max(1024)
  .refine((p) => !p.includes("\0"), "Path cannot contain null bytes")
  .refine((p) => path.isAbsolute(p), "Path must be an absolute directory path");

export const addProtectedFolderSchema = z.object({
  path: safeAbsolutePathSchema,
  label: z.string().trim().min(1).max(80).optional(),
  recursive: z.boolean().optional(),
  sensitivity: z.enum(["standard", "high"]).optional(),
});

export const toggleFolderSchema = z.object({
  id: positiveIntSchema,
  enabled: z.boolean(),
});

export const addExcludedFolderSchema = z.object({
  pattern: z
    .string()
    .trim()
    .min(1)
    .max(260)
    .refine((s) => !s.includes("\0"), "Pattern cannot contain null bytes"),
  reason: z.string().trim().max(200).optional(),
});

export const fileEventsFilterSchema = z
  .object({
    search: z.string().trim().max(200).optional(),
    eventType: z
      .enum([
        "all",
        "created",
        "modified",
        "deleted",
        "renamed",
        "extension_changed",
        "large_change",
        "watcher_error",
        "watcher_recovered",
      ])
      .optional(),
    severity: z.enum(["all", "info", "low", "medium", "high", "critical"]).optional(),
    limit: z.number().int().min(1).max(500).optional(),
    offset: z.number().int().min(0).max(1_000_000).optional(),
  })
  .optional();

export const updateSettingsSchema = z
  .object({
    minimizeToTray: z.boolean().optional(),
    startMinimized: z.boolean().optional(),
    launchAtStartup: z.boolean().optional(),
    notificationsEnabled: z.boolean().optional(),
    fileMonitorEnabled: z.boolean().optional(),
    hashEnabled: z.boolean().optional(),
    maxHashSizeMb: z.number().int().min(1).max(500).optional(),
    largeChangeMb: z.number().int().min(1).max(2048).optional(),
    debounceMs: z.number().int().min(80).max(2000).optional(),
    watchedExtensions: z
      .array(z.string().trim().min(1).max(16).regex(/^\.?[a-zA-Z0-9_-]+$/))
      .max(100)
      .optional(),
    retentionDays: z.number().int().min(1).max(3650).optional(),
    // localOnlyMode is strictly enforced server-side as true
    localOnlyMode: z.literal(true).optional(),
  })
  .strict();

export const phaseModuleSchema = z.enum(["network", "scanner", "protection"]);
