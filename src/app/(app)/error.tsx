"use client";

export default function ErrorPage({ reset }: { reset: () => void }) {
  return <div role="alert" className="panel p-6"><h1 className="mb-1 text-lg font-semibold">This page stopped working</h1><p className="mb-4 text-soft">Your data hasn&apos;t changed. Reload the page to carry on.</p><button className="btn" onClick={reset}>Reload page</button></div>;
}
