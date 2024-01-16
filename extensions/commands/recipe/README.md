# Recipe Commands

This directory contains commands useful for recipe management and build environment setup.

## Visual Studio Environment Setup

### Problem
When using Conan on Windows, builds may fail with errors like:
- `'nmake' is not recognized as an internal or external command`
- `'ml64' is not recognized as an internal or external command`

This happens because the Visual Studio build tools are not available in the current environment.

### Solution
Use the provided commands to set up the Visual Studio environment:

#### `conan setup-vs-env`
Sets up the Visual Studio environment for Conan builds.

**Options:**
- `--version`: Visual Studio version (e.g., 2019, 2022)
- `--arch`: Target architecture (x86 or x64, default: x64)
- `--vcvars`: Path to vcvarsall.bat (auto-detected if not specified)

**Usage:**
```bash
# Auto-detect and set up VS environment
conan setup-vs-env

# Specify architecture
conan setup-vs-env --arch x64

# Specify custom vcvarsall.bat path
conan setup-vs-env --vcvars "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvarsall.bat"
```

#### `conan check-vs-tools`
Checks if Visual Studio build tools are available in the current environment.

**Usage:**
```bash
conan check-vs-tools
```

### Alternative Solutions

1. **Use Developer Command Prompt**: Open "Developer Command Prompt for VS" from the Start Menu
2. **Manual vcvarsall.bat**: Call vcvarsall.bat manually before running Conan commands
3. **Set build_policy**: Use `--build=missing` or `--build=never` and pre-build packages

### Example Workflow

```bash
# Check if VS tools are available
conan check-vs-tools

# If tools are missing, set up environment
conan setup-vs-env

# Run the generated batch file
setup_vs_env.bat

# Now run your Conan commands in the same prompt
conan install . --build=missing
```

### Troubleshooting

- **Visual Studio not found**: Ensure Visual Studio is installed with C++ development tools
- **Wrong architecture**: Use `--arch x86` for 32-bit builds
- **Custom installation**: Use `--vcvars` to specify custom Visual Studio installation path
