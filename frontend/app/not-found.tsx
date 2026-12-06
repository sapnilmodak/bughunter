import Link from 'next/link';
import { StatusScreen } from '@/components/ui/StatusScreen';

export default function NotFound() {
  return (
    <StatusScreen
      kanji="迷"
      eyebrow="404 · 道に迷いました"
      title="This page doesn’t exist"
      message="The link may be old, or the page was moved. Head back to the console."
      actions={
        <>
          <Link href="/dashboard" className="btn btn-primary">
            Go to dashboard
          </Link>
          <Link href="/" className="btn btn-secondary">
            Home
          </Link>
        </>
      }
    />
  );
}
