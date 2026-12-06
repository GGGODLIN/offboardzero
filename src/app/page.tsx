import { JudgeConsole } from '@/components/JudgeConsole';
import { loadDefaultRunReceiptAsync } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export default async function HomePage() {
  const receipt = await loadDefaultRunReceiptAsync();
  return <JudgeConsole receipt={receipt} />;
}
