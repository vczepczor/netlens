/**
 * Minimal stand-in for `@tauri-apps/api/core`'s `Channel` in jsdom tests:
 * the real one needs the Tauri runtime. Tests push events with `emit`.
 */
export class FakeChannel<T> {
  onmessage: (event: T) => void = () => {};

  emit(event: T) {
    this.onmessage(event);
  }
}
