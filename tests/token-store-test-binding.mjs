// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 RISCON Co., Ltd. and Vericull Contributors
import { VericullTokenStore } from "../src/token-store.js";

// The Node and browser test harnesses run the production object against isolated test storage.
export function createTestTokenBinding(legacyKv) {
  const objects = new Map();
  return {
    idFromName: (name) => name,
    get(id) {
      if (!objects.has(id)) {
        const records = new Map();
        const operations = {
          get: async (key) => structuredClone(records.get(key)),
          put: async (key, value) => { records.set(key, structuredClone(value)); },
        };
        let completed = Promise.resolve();
        const storage = {
          ...operations,
          setAlarm: async () => {},
          transaction(fn) {
            const next = completed.then(() => fn(operations));
            completed = next.catch(() => {});
            return next;
          },
        };
        objects.set(id, new VericullTokenStore({ storage }, { VERICULL_STORE: legacyKv }));
      }
      return objects.get(id);
    },
  };
}
