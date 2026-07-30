# Contributing Guide

Thank you for your interest in contributing to Sentinel Antivirus! This guide will help you get started.

## Code of Conduct

- Be respectful and inclusive
- Provide constructive feedback
- Focus on what is best for the community
- Show empathy towards other contributors

## Getting Started

### Prerequisites

- Python 3.8 or higher
- Git
- Basic understanding of PyQt5
- Familiarity with antivirus concepts (optional but helpful)

### Development Setup

1. **Fork the repository**

   ```bash
   # On GitHub, click the "Fork" button
   ```

2. **Clone your fork**

   ```bash
   git clone https://github.com/yourusername/sentinel-antivirus.git
   cd sentinel-antivirus
   ```

3. **Create a virtual environment**

   ```bash
   python -m venv venv
   venv\Scripts\activate  # On Windows
   # source venv/bin/activate  # On Linux/Mac
   ```

4. **Install dependencies**

   ```bash
   pip install -r requirements.txt
   pip install pytest pytest-cov black flake8 mypy
   ```

5. **Install in editable mode**

   ```bash
   pip install -e .
   ```

## Development Workflow

### Branch Strategy

- `main`: Stable production code
- `develop`: Development branch for next release
- `feature/*`: Feature branches
- `bugfix/*`: Bug fix branches
- `docs/*`: Documentation updates

### Creating a Feature Branch

```bash
git checkout develop
git pull origin develop
git checkout -b feature/your-feature-name
```

### Making Changes

1. **Write code following the style guide**
2. **Add tests for new functionality**
3. **Update documentation**
4. **Run tests and linting**

```bash
# Run tests
pytest

# Run tests with coverage
pytest --cov=sentinel

# Format code
black sentinel/

# Check linting
flake8 sentinel/

# Type checking
mypy sentinel/
```

### Committing Changes

Follow conventional commit format:

```
type(scope): description

[optional body]

[optional footer]
```

Types:
- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

Examples:
```
feat(scanner): add custom scan type support
fix(quarantine): handle file permission errors
docs(api): update SignatureChecker documentation
```

### Pull Request Process

1. **Update your branch**

   ```bash
   git add .
   git commit -m "feat: your feature description"
   git push origin feature/your-feature-name
   ```

2. **Create Pull Request**
   - Go to GitHub
   - Click "New Pull Request"
   - Select your branch
   - Fill in the PR template

3. **PR Checklist**
   - [ ] Code follows style guidelines
   - [ ] Tests added/updated
   - [ ] Documentation updated
   - [ ] All tests pass
   - [ ] No linting errors
   - [ ] Commit messages follow convention

## Coding Standards

### Python Style

- Follow PEP 8
- Use Black for formatting
- Maximum line length: 100 characters
- Use type hints where appropriate
- Docstrings for all public functions/classes

### Example Code Style

```python
"""Module description."""

from __future__ import annotations

from typing import Optional

from sentinel.core.models import ThreatItem


class ExampleClass:
    """Class description."""
    
    def __init__(self, param: str) -> None:
        """Initialize the class.
        
        Args:
            param: Description of parameter
        """
        self.param = param
    
    def example_method(self, value: int) -> Optional[str]:
        """Method description.
        
        Args:
            value: Description of value
            
        Returns:
            Optional string result
        """
        if value > 0:
            return str(value)
        return None
```

### PyQt5 Guidelines

- Use signals/slots for thread communication
- Keep UI operations on main thread
- Use QThread for long-running operations
- Clean up resources in cleanup methods

### Database Guidelines

- Use parameterized queries
- Handle connection errors gracefully
- Use transactions for multi-step operations
- Close connections when done

## Testing

### Test Structure

```
tests/
├── unit/
│   ├── test_scanner.py
│   ├── test_quarantine.py
│   ├── test_signatures.py
│   └── test_database.py
├── integration/
│   ├── test_scan_workflow.py
│   └── test_quarantine_workflow.py
└── conftest.py
```

### Writing Tests

```python
import pytest
from sentinel.core import SignatureChecker, SignatureDB


def test_eicar_detection():
    """Test EICAR string detection."""
    db = SignatureDB()
    checker = SignatureChecker(db)
    
    # Create test file with EICAR string
    test_file = Path("test_eicar.txt")
    test_file.write_text(b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")
    
    try:
        is_eicar, reason = checker.check_eicar(test_file)
        assert is_eicar
        assert "EICAR" in reason
    finally:
        test_file.unlink()
```

### Running Tests

```bash
# Run all tests
pytest

# Run specific test file
pytest tests/unit/test_scanner.py

# Run with coverage
pytest --cov=sentinel --cov-report=html

# Run specific test
pytest tests/unit/test_scanner.py::test_eicar_detection
```

## Documentation

### Code Documentation

- Use docstrings for all modules, classes, and public functions
- Include parameter descriptions
- Include return value descriptions
- Include usage examples for complex functions

### API Documentation

- Update API.md when adding new public methods
- Include examples for new features
- Document breaking changes

### README Updates

- Update README.md for user-facing changes
- Add screenshots for UI changes
- Update installation instructions if needed

## Project Structure

```
sentinel/
├── main.py              # Entry point
├── requirements.txt     # Dependencies
├── README.md            # User documentation
├── docs/                # Detailed documentation
│   ├── INSTALLATION.md
│   ├── ARCHITECTURE.md
│   ├── API.md
│   └── CONTRIBUTING.md
├── config/              # Configuration files
├── data/                # Data files (signatures)
├── sentinel/            # Main package
│   ├── app.py          # Application bootstrap
│   ├── core/           # Business logic
│   ├── ui/             # User interface
│   └── utils/          # Utilities
└── tests/              # Test suite
```

## Common Tasks

### Adding a New Detection Rule

1. Add detection method to `SignatureChecker`
2. Add corresponding `ThreatType` enum value
3. Write unit tests
4. Update documentation
5. Submit PR

### Adding a New UI Page

1. Create page class in `sentinel/ui/pages/`
2. Add page to `MainWindow._init_pages()`
3. Add navigation button in `MainWindow._build_sidebar()`
4. Test navigation
5. Update documentation

### Adding a New Setting

1. Add property to `SettingsStore`
2. Add to `default_config.json`
3. Add UI control in `SettingsPage`
4. Write tests
5. Update documentation

## Issue Reporting

### Bug Reports

Include:
- Python version
- Operating system
- Steps to reproduce
- Expected behavior
- Actual behavior
- Error messages/tracebacks

### Feature Requests

Include:
- Use case description
- Proposed implementation
- Alternative approaches considered
- Potential impact on existing features

## Release Process

### Versioning

Follow semantic versioning: `MAJOR.MINOR.PATCH`

- MAJOR: Breaking changes
- MINOR: New features (backwards compatible)
- PATCH: Bug fixes

### Release Checklist

- [ ] All tests pass
- [ ] Documentation updated
- [ ] CHANGELOG.md updated
- [ ] Version bumped
- [ ] Tag created
- [ ] Release notes written

## Getting Help

- **GitHub Issues**: For bugs and feature requests
- **Discussions**: For questions and ideas
- **Documentation**: Check docs/ folder first

## Recognition

Contributors will be acknowledged in:
- CONTRIBUTORS.md file
- Release notes for significant contributions
- Project documentation

## License

By contributing, you agree that your contributions will be licensed under the same license as the project.

Thank you for contributing to Sentinel Antivirus!
