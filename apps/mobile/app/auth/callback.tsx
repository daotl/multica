import { Redirect } from "expo-router";

// A live system auth session consumes its own nonce-bound callback. A link
// opened without a pending session does not sign in or leave a spinner behind.
export default function AuthCallback() {
  return <Redirect href="/" />;
}
