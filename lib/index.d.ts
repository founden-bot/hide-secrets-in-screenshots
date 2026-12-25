export type SecretKind = "key" | "password" | "database" | "email" | "phone" | "card" | "iban" | "id" | "ip" | "user";
export type Covered = { kind: SecretKind; /** Such as API_KEY_1. The same value has the same label. */ label: string; x: number; y: number; w: number; h: number };
export type Reader = { read(png: Uint8Array): Promise<unknown[]>; close(): Promise<unknown> };
export const KINDS: SecretKind[];
/** Keep one open when you cover many pictures: starting it takes most of the time. Close it when you are done. */
export function openReader(): Promise<Reader>;
export function hideSecrets(
  picture: string | URL | Uint8Array,
  options?: { /** Every kind when left out. */ only?: SecretKind[]; /** false paints plain bars. */ labels?: boolean; reader?: Reader },
): Promise<{ png: Buffer; /** The words of the picture, with a label in place of each secret. */ text: string; found: Covered[]; width: number; height: number }>;
