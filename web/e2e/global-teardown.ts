import { stopHub } from "./hub";

export default function globalTeardown() {
  stopHub();
}
