import Link from "next/link";

export default function NotFound() {
  return <main className="grid min-h-dvh place-items-center p-6"><div className="max-w-sm"><h1 className="mb-1 text-xl font-semibold">Page not found</h1><p className="mb-4 text-soft">The address may be mistyped, or the page has moved.</p><Link href="/dashboard" className="btn">Go to overview</Link></div></main>;
}
