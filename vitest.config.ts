import { defineConfig } from 'vitest/config';

// Node-only: the tests cover the pure modules (matchers, cookies, relay timing, the upload/relay client). Nothing
// here imports react-native; the component and the native module need a device (README "Device checks").
export default defineConfig({
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
