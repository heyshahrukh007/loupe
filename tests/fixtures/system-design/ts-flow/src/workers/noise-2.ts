import { subscribe } from '../queue';
export function start() {
  subscribe('NoiseTopic2', () => {});
}
