import { persist } from '../domain/orders';
export function create() {
  return persist();
}
