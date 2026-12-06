"use client";

import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams, useRouter } from "next/navigation";
import { useQueryClient } from "@tanstack/react-query";
import { sanitizeNextUrl, useAuthStore } from "@multica/core/auth";
import { useConfigStore } from "@multica/core/config";
import { workspaceKeys } from "@multica/core/workspace/queries";
import { paths, resolvePostAuthDestination } from "@multica/core/paths";
import { api } from "@multica/core/api";
import type { User } from "@multica/core/types";
import { createLogger } from "@multica/core/logger";
import {
  CliAuthorizeCard,
  validateCliCallback,
  redirectToCliCallback,
  peekGoogleOAuthState,
  consumeGoogleOAuthState,
  buildDesktopCallbackUrl,
} from "@multica/views/auth";
import {
  Card,
  CardHeader,
  CardTitle,
  CardDescription,
  CardContent,
} from "@multica/ui/components/ui/card";
import { Button } from "@multica/ui/components/ui/button";
import { useT } from "@multica/views/i18n";
import { Loader2 } from "@multica/ui/icons";
import { CliCallbackError } from "@/features/auth/cli-callback-error";
import { setLoggedInCookie } from "@/features/auth/auth-cookie";
import { callbackErrorFrom, type CallbackError } from "./callback-error";

const authLogger = createLogger("auth.callback");

interface PendingCliAuth {
  token: string;
  email: string;
  callbackUrl: string;
  cliState: string;
  skipLoginMarker?: boolean;
}

interface DesktopHandoffState {
  token: string;
  nonce?: string;
  mobile?: boolean;
}

function oidcAppState(appState: string) {
  const parts = new Map<string, string>();
  for (const part of appState.split(",")) {
    const separator = part.indexOf(":");
    if (separator < 0) continue;
    try {
      parts.set(part.slice(0, separator), decodeURIComponent(part.slice(separator + 1)));
    } catch {
      // Ignore malformed individual fields without affecting the others.
    }
  }
  return parts;
}

function nativeCallbackUrl(handoff: DesktopHandoffState) {
  return handoff.mobile
    ? `multica://auth/callback?token=${encodeURIComponent(handoff.token)}&mobile_nonce=${encodeURIComponent(handoff.nonce ?? "")}`
    : buildDesktopCallbackUrl(handoff.token, handoff.nonce);
}

function CallbackContent() {
  const { t } = useT("auth");
  const router = useRouter();
  const searchParams = useSearchParams();
  const qc = useQueryClient();
  const loginWithGoogle = useAuthStore((s) => s.loginWithGoogle);
  const loginWithOIDC = useAuthStore((s) => s.loginWithOIDC);
  const allowPrivateCliCallback = useConfigStore(
    (s) => s.allowPrivateCliCallback,
  );
  const configStatus = useConfigStore((s) => s.configStatus);
  const [error, setError] = useState<CallbackError | null>(null);
  const [desktopHandoff, setDesktopHandoff] =
    useState<DesktopHandoffState | null>(null);
  const [pendingCliAuth, setPendingCliAuth] = useState<PendingCliAuth | null>(
    null,
  );
  const [cliAuthorizing, setCliAuthorizing] = useState(false);
  // Single-use OAuth codes must only be exchanged once even if React StrictMode
  // re-invokes mount effects in development.
  const exchangedCodeRef = useRef<string | null>(null);

  useEffect(() => {
    const code = searchParams.get("code");
    const errorParam = searchParams.get("error");
    if (errorParam) {
      authLogger.warn("OAuth returned an error parameter");
      setError(
        errorParam === "access_denied"
          ? { kind: "access_denied" }
          : { kind: "login_failed" },
      );
      return;
    }

    if (!code) {
      setError({ kind: "missing_code" });
      return;
    }

    if (exchangedCodeRef.current === code) {
      return;
    }

    const completeWebLogin = async (user: User, nextUrl: string | null) => {
      const list = await api.listWorkspaces();
      qc.setQueryData(workspaceKeys.list(), list);
      if (nextUrl) {
        router.push(nextUrl);
        return;
      }
      if (!user.onboarded_at) {
        try {
          const invites = await api.listMyInvitations();
          if (invites.length > 0) {
            qc.setQueryData(workspaceKeys.myInvitations(), invites);
            router.push(paths.invitations());
            return;
          }
        } catch {
          // Invitation lookup failure must not block sign-in.
        }
      }
      router.push(resolvePostAuthDestination(list, user.onboarded_at != null));
    };

    const stateParam = searchParams.get("state");
    if (stateParam?.startsWith("oidc.")) {
      if (configStatus === "idle" || configStatus === "loading") return;
      exchangedCodeRef.current = code;
      loginWithOIDC(code, stateParam, (appState) => {
        const destination = oidcAppState(appState);
        return !destination.has("cli_callback") && !destination.has("platform");
      })
        .then(({ user, token, appState }) => {
          const destination = oidcAppState(appState);
          const cliCallback = destination.get("cli_callback");
          if (cliCallback) {
            if (!validateCliCallback(cliCallback, { allowPrivateIps: allowPrivateCliCallback })) {
              setError({ kind: "invalid_cli_callback" });
              return;
            }
            setPendingCliAuth({
              token, email: user.email, callbackUrl: cliCallback,
              cliState: destination.get("cli_state") ?? "", skipLoginMarker: true,
            });
            return;
          }
          const platform = destination.get("platform");
          if (platform === "desktop" || platform === "mobile") {
            const mobile = platform === "mobile";
            const nonce = destination.get(mobile ? "mobile_nonce" : "desktop_nonce");
            const handoff = { token, nonce, mobile };
            if (!nonce || (mobile && !/^[-a-zA-Z0-9]{16,64}$/.test(nonce))) {
              setError({ kind: "invalid_state" });
              return;
            }
            setDesktopHandoff(handoff);
            window.location.href = nativeCallbackUrl(handoff);
            return;
          }
          setLoggedInCookie();
          return completeWebLogin(user, sanitizeNextUrl(destination.get("next") ?? null));
        })
        .catch((err) => setError(callbackErrorFrom(err)));
      return;
    }
    const peeked = peekGoogleOAuthState(stateParam);
    if (!peeked) {
      exchangedCodeRef.current = code;
      authLogger.warn("Google OAuth callback rejected due to missing or mismatched state");
      setError({ kind: "invalid_state" });
      return;
    }

    if (
      peeked.cliCallback &&
      !validateCliCallback(peeked.cliCallback, {
        allowPrivateIps: allowPrivateCliCallback,
      }) &&
      (configStatus === "idle" || configStatus === "loading") &&
      validateCliCallback(peeked.cliCallback, { allowPrivateIps: true })
    ) {
      return;
    }

    exchangedCodeRef.current = code;

    const oauthState = consumeGoogleOAuthState(stateParam);
    if (!oauthState) {
      authLogger.warn("Google OAuth callback state could not be consumed");
      setError({ kind: "invalid_state" });
      return;
    }

    const isDesktop = oauthState.platform === "desktop";
    const desktopNonce = oauthState.desktopNonce;
    const nextUrl = sanitizeNextUrl(oauthState.next ?? null);
    const cliCallback = oauthState.cliCallback ?? null;
    const cliState = oauthState.cliState ?? "";

    if (
      cliCallback !== null &&
      !validateCliCallback(cliCallback, {
        allowPrivateIps: allowPrivateCliCallback,
      })
    ) {
      setError({ kind: "invalid_cli_callback" });
      return;
    }

    const redirectUri = `${window.location.origin}/auth/callback`;

    if (cliCallback) {
      // CLI login flow: exchange the Google code for a JWT, then require
      // explicit user confirmation showing the callback host before redirecting.
      api
        .googleLogin(code, redirectUri)
        .then(({ token, user }) => {
          setPendingCliAuth({
            token,
            email: user?.email ?? "",
            callbackUrl: cliCallback,
            cliState,
          });
        })
        .catch((err) => {
          authLogger.error("CLI Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    } else if (isDesktop) {
      // Native app flow: exchange code for token, then redirect via deep link.
      api
        .googleLogin(code, redirectUri)
        .then(({ token }) => {
          setDesktopHandoff({ token, nonce: desktopNonce });
          window.location.href = buildDesktopCallbackUrl(token, desktopNonce);
        })
        .catch((err) => {
          authLogger.error("Desktop Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    } else {
      // Normal web flow
      loginWithGoogle(code, redirectUri)
        .then((loggedInUser) => completeWebLogin(loggedInUser, nextUrl))
        .catch((err) => {
          authLogger.error("Web Google OAuth callback failed", err);
          setError(callbackErrorFrom(err));
        });
    }
  }, [
    searchParams,
    loginWithGoogle,
    loginWithOIDC,
    router,
    qc,
    allowPrivateCliCallback,
    configStatus,
  ]);

  const errorDescription = (() => {
    if (!error) return null;
    switch (error.kind) {
      case "invalid_cli_callback":
        return null;
      case "invalid_state":
        return t(($) => $.web.callback.invalid_state);
      case "raw":
        return error.text;
      case "missing_code":
        return t(($) => $.web.callback.missing_code);
      case "access_denied":
        return t(($) => $.web.callback.access_denied);
      case "login_failed":
        return t(($) => $.web.callback.login_failed);
      case "account_disabled":
        return t(($) => $.web.callback.account_disabled);
      case "signup_prohibited":
        return t(($) => $.web.callback.signup_prohibited);
      case "email_not_allowed":
        return t(($) => $.web.callback.email_not_allowed);
      case "google_account_no_email":
        return t(($) => $.web.callback.google_account_no_email);
      case "oauth_code_invalid":
        return t(($) => $.web.callback.oauth_code_invalid);
    }
  })();

  if (pendingCliAuth) {
    return (
      <CliAuthorizeCard
        email={pendingCliAuth.email}
        callbackUrl={pendingCliAuth.callbackUrl}
        loading={cliAuthorizing}
        onAuthorize={() => {
          setCliAuthorizing(true);
          if (!pendingCliAuth.skipLoginMarker) setLoggedInCookie();
          redirectToCliCallback(
            pendingCliAuth.callbackUrl,
            pendingCliAuth.token,
            pendingCliAuth.cliState,
          );
        }}
        secondaryLabel={t(($) => $.cli.cancel)}
        onSecondaryAction={() => {
          router.push(paths.login());
        }}
      />
    );
  }

  if (desktopHandoff) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Card className="w-full max-w-sm">
          <CardHeader className="text-center">
            <CardTitle className="text-display-sm">
              {t(($) => desktopHandoff.mobile ? $.web.mobile_handoff.opening_title : $.web.desktop_handoff.opening_title)}
            </CardTitle>
            <CardDescription>
              {t(($) => desktopHandoff.mobile ? $.web.mobile_handoff.opening_description : $.web.desktop_handoff.opening_description)}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center">
            <Button
              variant="outline"
              onClick={() => {
                window.location.href = nativeCallbackUrl(desktopHandoff);
              }}
            >
              {t(($) => desktopHandoff.mobile ? $.web.mobile_handoff.open_button : $.web.desktop_handoff.open_button)}
            </Button>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (error?.kind === "invalid_cli_callback") return <CliCallbackError />;

  if (error) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <Card className="w-full max-w-sm">
          <CardHeader className="text-center">
            <CardTitle className="text-display-sm">
              {t(($) => $.web.callback.failed_title)}
            </CardTitle>
            <CardDescription>
              {errorDescription}
            </CardDescription>
          </CardHeader>
          <CardContent className="flex justify-center">
            <a href={paths.login()} className="text-primary underline-offset-4 hover:underline">
              {t(($) => $.web.callback.back_to_login)}
            </a>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="flex min-h-screen items-center justify-center">
      <Card className="w-full max-w-sm">
        <CardHeader className="text-center">
          <CardTitle className="text-display-sm">
            {t(($) => $.web.callback.signing_in)}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex justify-center">
          <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
        </CardContent>
      </Card>
    </div>
  );
}

export default function CallbackPage() {
  return (
    <Suspense fallback={null}>
      <CallbackContent />
    </Suspense>
  );
}
