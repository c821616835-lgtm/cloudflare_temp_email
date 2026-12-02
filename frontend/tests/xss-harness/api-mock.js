import { buildStoredRecord } from './fixture.js';

// Stand-in for frontend/src/api used only by the telegram mail view under test.
// It returns the stored raw row the real /telegram/get_mail handler returns.
export const api = {
    fetch: async (path) => {
        if (path === '/telegram/get_mail') {
            return buildStoredRecord();
        }
        throw new Error(`unexpected api path ${path}`);
    },
};
