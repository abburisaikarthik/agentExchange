import { startHub } from "./hub";

export default async function globalSetup() {
  await startHub();
}
