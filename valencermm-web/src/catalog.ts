/** The Install application form after a catalog search result is picked: only the ids change. */
export function pickPackage<T extends { apps: string }>(form: T, id: string): T {
  return { ...form, apps: id };
}
