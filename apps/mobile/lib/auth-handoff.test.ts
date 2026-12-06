import { describe, expect, it } from "vitest";
import { buildMobileLoginUrl, getAuthHandoffToken } from "./auth-handoff";

describe("mobile auth handoff", () => {
  it("builds the web login URL without losing an existing path", () => {
    expect(buildMobileLoginUrl("https://multica.example/base", "pending-nonce")).toBe(
      "https://multica.example/login?platform=mobile&mobile_nonce=pending-nonce",
    );
  });

  it("accepts only the registered Multica auth callback", () => {
    expect(
      getAuthHandoffToken("multica://auth/callback?token=signed-jwt&mobile_nonce=pending-nonce", "pending-nonce"),
    ).toBe("signed-jwt");
    expect(
      getAuthHandoffToken("multica://settings/callback?token=signed-jwt&mobile_nonce=pending-nonce", "pending-nonce"),
    ).toBeNull();
    expect(
      getAuthHandoffToken("https://auth/callback?token=signed-jwt&mobile_nonce=pending-nonce", "pending-nonce"),
    ).toBeNull();
    expect(getAuthHandoffToken("multica://auth/callback?token=signed-jwt", "pending-nonce")).toBeNull();
    expect(getAuthHandoffToken("multica://auth/callback?token=signed-jwt&mobile_nonce=older-nonce", "pending-nonce")).toBeNull();
  });
});
