"use client";

import { SignIn, UserButton, useAuth } from "@lumoauth/nextjs";

// The sign-up page of the organization, hosted by LumoAuth.
const signUpUrl = `${process.env.NEXT_PUBLIC_LUMOAUTH_DOMAIN}/orgs/${process.env.NEXT_PUBLIC_LUMOAUTH_ORG_ID}/register`;

export default function Home() {
  const { isLoaded, isSignedIn, user } = useAuth();

  if (!isLoaded) return null;

  if (!isSignedIn) {
    return (
      <main style={{ padding: "4rem", maxWidth: 480, margin: "0 auto" }}>
        <h1>LumoAuth Starter</h1>
        <p>Sign in to continue.</p>
        <SignIn signUpUrl={signUpUrl} />
      </main>
    );
  }

  return (
    <main style={{ padding: "4rem", maxWidth: 480, margin: "0 auto" }}>
      <header style={{ display: "flex", justifyContent: "space-between" }}>
        <h1>Welcome, {user?.displayName ?? user?.email}</h1>
        <UserButton />
      </header>
      <p>You're authenticated. Build something here.</p>
    </main>
  );
}
