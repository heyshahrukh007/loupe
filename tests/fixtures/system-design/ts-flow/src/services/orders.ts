import { insert } from '../db/orders';
import { publish } from '../queue';
export function place() {
  publish('OrderPlaced', { id: 1 });
  return insert();
}
