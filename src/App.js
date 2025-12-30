import React from 'react';
import { Analytics } from '@vercel/analytics/react';
import './App.css';

function App() {
  return (
    <div className="App">
      <header className="App-header">
        <h1>Security Scanner</h1>
        <p>Welcome to the Security Scanner Application</p>
      </header>
      <Analytics />
    </div>
  );
}

export default App;
