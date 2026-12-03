import './App.css';

function App() {
  return (
    <div className="popup">
      <header className="popup-header">Commit Guard</header>
      <main className="popup-main">
        <button className="analyze-btn" type="button">
          Analyze this commit
        </button>
      </main>
    </div>
  );
}

export default App;