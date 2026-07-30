# Installation Guide

This guide will help you install and set up Sentinel Antivirus on your system.

## System Requirements

- **Operating System**: Windows 10 or later
- **Python**: Python 3.8 or higher
- **Memory**: Minimum 4GB RAM (8GB recommended)
- **Disk Space**: 100MB for application, additional space for quarantine and database

## Prerequisites

### Python Installation

1. Download Python from [python.org](https://www.python.org/downloads/)
2. During installation, check **"Add Python to PATH"**
3. Verify installation:
   ```bash
   python --version
   ```

### PyQt5 Dependencies

Sentinel uses PyQt5 for the GUI. This will be installed automatically with pip.

## Installation Steps

### 1. Clone or Download the Repository

```bash
git clone https://github.com/yourusername/sentinel-antivirus.git
cd sentinel-antivirus
```

Or download and extract the ZIP file from the releases page.

### 2. Create Virtual Environment (Recommended)

```bash
python -m venv venv
venv\Scripts\activate
```

### 3. Install Dependencies

```bash
pip install -r requirements.txt
```

This will install:
- PyQt5 >= 5.15 (GUI framework)
- pytest >= 7.0 (Testing framework)

### 4. Verify Installation

Run the application to verify everything is working:

```bash
python main.py
```

The Sentinel window should open with the Status page displayed.

## Data Locations

Sentinel stores data in your user AppData folder:

- **Configuration**: `%APPDATA%\Sentinel\config.json`
- **Database**: `%APPDATA%\Sentinel\sentinel.db`
- **Quarantine**: `%APPDATA%\Sentinel\quarantine\`

To access these folders:
1. Press `Win + R`
2. Type `%APPDATA%` and press Enter
3. Navigate to the `Sentinel` folder

## Uninstallation

To completely remove Sentinel:

1. Delete the application folder
2. Delete the data folder:
   - Navigate to `%APPDATA%\Sentinel`
   - Delete the entire `Sentinel` folder
3. (Optional) Remove the virtual environment if you created one

## Troubleshooting

### Import Errors

If you encounter import errors:

```bash
pip install --upgrade pip
pip install --force-reinstall -r requirements.txt
```

### PyQt5 Display Issues

If the window doesn't display properly:

1. Ensure your graphics drivers are up to date
2. Try running with high DPI awareness:
   ```bash
   python main.py
   ```

### Database Lock Errors

If you see database lock errors:
1. Close all instances of Sentinel
2. Delete `sentinel.db` from `%APPDATA%\Sentinel\`
3. Restart the application (it will recreate the database)

## Portable Installation

For a portable installation (without system-wide changes):

1. Extract the application folder to a USB drive or desired location
2. Run `python main.py` directly from that folder
3. Data will still be stored in `%APPDATA%\Sentinel`

## Development Installation

For development purposes:

```bash
# Install in editable mode
pip install -e .

# Install development dependencies
pip install pytest pytest-cov black flake8
```

## Next Steps

- Read the [Architecture Documentation](ARCHITECTURE.md) to understand the system design
- Check the [API Documentation](API.md) for integration details
- See [Contributing Guide](CONTRIBUTING.md) if you want to contribute
