import type { AppProps } from 'next/app';
import Providers from '../src/components/Providers';
import { ConsoleRouteGuard } from '../src/components/navigation/ConsoleRouteGuard';
import '@xyflow/react/dist/style.css';
import '../src/styles/globals.css';

export default function App({ Component, pageProps }: AppProps) {
  return (
    <Providers>
      <ConsoleRouteGuard>
        <Component {...pageProps} />
      </ConsoleRouteGuard>
    </Providers>
  );
}
