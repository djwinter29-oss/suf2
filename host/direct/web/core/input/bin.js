import { bytesOf } from "./shared.js";
import { checkBase } from "./address.js";

export function parseBin(input, base) {
  checkBase(base);
  return [{ address: base, bytes: bytesOf(input) }];
}
