import { JudgeConsole } from '@/components/JudgeConsole';
import { loadDefaultRunReceipt } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export default function HomePage() {
  const receipt = loadDefaultRunReceipt();
  return <JudgeConsole receipt={receipt} />;
}
