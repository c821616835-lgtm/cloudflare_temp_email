import { CONSTANTS } from "../constants";
import { matchesBlockKeyword } from "../utils";

export const isBlocked = async (from: string, env: Bindings): Promise<boolean> => {
    if (env.BLACK_LIST && matchesBlockKeyword(from, env.BLACK_LIST.split(","))) {
        return true;
    }
    if (!env.KV) {
        return false;
    }
    const blockList = await env.KV.get<string[]>(CONSTANTS.EMAIL_KV_BLACK_LIST, 'json') || [];
    if (matchesBlockKeyword(from, blockList)) {
        return true;
    }
    return false;
}
