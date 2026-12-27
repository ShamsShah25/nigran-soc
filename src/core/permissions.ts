import type { Role } from "./types";

export const PERMISSIONS = {
  read: ["viewer", "analyst", "admin"],
  triage: ["analyst", "admin"],
  ingest: ["analyst", "admin"],
  administer: ["admin"],
} as const satisfies Record<string, readonly Role[]>;

export type Permission = keyof typeof PERMISSIONS;

export const can = (role: Role, permission: Permission) =>
  (PERMISSIONS[permission] as readonly Role[]).includes(role);
