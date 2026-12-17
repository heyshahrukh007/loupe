import { subscribe } from '../queue';
import { insert } from '../db/shipments';
export function start() {
  subscribe('OrderPlaced', (event: unknown) => insert(event));
}
