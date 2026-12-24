# Image Rendering

`fetch` can render images directly in your terminal when fetching image URLs.

## Image Control

### `--image OPTION`

Control how images are rendered:

| Value      | Description                                           |
| ---------- | ----------------------------------------------------- |
| `auto`     | Use only built-in decoders (default)                  |
| `external` | Try built-in decoders, then bounded external adapters |
| `off`      | Disable image rendering                               |

`native` remains accepted as a compatibility alias for `auto`. External
programs never run in `auto` mode. When `--article` formats a document on a
terminal, embedded images use this same policy. Images are not fetched for
files, pipes, or clipboard output.

```sh
fetch --image auto example.com/photo.jpg
fetch --image off example.com/image.png
```

## Supported Image Formats

### Built-in Decoders (Native)

These formats are decoded without external tools:

- **JPEG** - `.jpg`, `.jpeg`
- **PNG** - `.png`
- **GIF** - `.gif` (animated in iTerm2; still frame in other terminals)
- **TIFF** - `.tiff`, `.tif`
- **WebP** - `.webp`

### With External Adapters

When `--image external` is selected, these additional formats are supported if you have the required tools installed:

- **AVIF** - `.avif`
- **HEIF/HEIC** - `.heif`, `.heic`
- **BMP** - `.bmp`
- **And many more...**

### Images That Cannot Be Rendered

If `fetch` cannot render an image, it prints a warning with the reason. It then
handles the body as an ordinary response: text is shown, and binary data gives
the binary data warning. The exit code still depends on the HTTP status.

SVG is text, so `fetch` formats it as XML instead of drawing it.

## Terminal Protocols

`fetch` automatically detects your terminal and uses the best available image protocol.

### Kitty Graphics Protocol

**Supported terminals**: Kitty, Ghostty, Konsole, Rex

The highest quality protocol with full color support and efficient transmission.

### iTerm2 Inline Images

**Supported terminals**: iTerm2, WezTerm, Hyper, Mintty

Base64-encoded images displayed inline. In iTerm2, bounded animated GIFs
play in the terminal without keeping `fetch` running. Other terminals receive
a still PNG frame.

### Unicode Block Characters

**Supported terminals**: All terminals

Fallback rendering using Unicode block characters (▀▄█). Works everywhere but with reduced resolution.

## Terminal Detection

`fetch` detects your terminal emulator through environment variables:

| Terminal         | Detection Method                               |
| ---------------- | ---------------------------------------------- |
| Kitty            | `KITTY_PID` or `TERM=xterm-kitty`              |
| Ghostty          | `GHOSTTY_BIN_DIR` or `TERM=xterm-ghostty`      |
| Rex              | `REX_BIN_DIR` or `TERM_PROGRAM=rex`           |
| iTerm2           | `ITERM_SESSION_ID` or `TERM_PROGRAM=iTerm.app` |
| WezTerm          | `WEZTERM_EXECUTABLE` or `TERM_PROGRAM=WezTerm` |
| Konsole          | `KONSOLE_VERSION`                              |
| Hyper            | `TERM_PROGRAM=Hyper`                           |
| Mintty           | `TERM_PROGRAM=mintty`                          |
| VS Code          | `TERM_PROGRAM=vscode` or `VSCODE_INJECTION`    |
| Windows Terminal | `WT_SESSION`                                   |
| Apple Terminal   | `TERM_PROGRAM=Apple_Terminal`                  |
| Alacritty        | `TERM=alacritty`                               |
| Zellij           | `ZELLIJ`                                       |
| tmux             | `TERM_PROGRAM=tmux`                            |

## External Adapters

When native decoders can't handle an image format, `fetch` tries external tools in this order:

### 1. VIPS (`vips`)

Fast image processing library.

```sh
# Install on macOS
brew install vips

# Install on Ubuntu/Debian
apt install libvips-tools
```

### 2. ImageMagick (`magick`)

Comprehensive image manipulation tool.

```sh
# Install on macOS
brew install imagemagick

# Install on Ubuntu/Debian
apt install imagemagick
```

### 3. FFmpeg (`ffmpeg`)

Multimedia framework with image support.

```sh
# Install on macOS
brew install ffmpeg

# Install on Ubuntu/Debian
apt install ffmpeg
```

## Configuration

Set image rendering preferences in your [configuration file](configuration.md):

```ini
# Disable image rendering
image = off

# Allow bounded external adapters after built-in decoders
image = external

# Built-in decoders only (default)
image = auto
```

## Image Sizing

Images are automatically resized to fit within 80% of the terminal height while maintaining aspect ratio. This ensures images don't overwhelm the terminal display.

## Examples

### View an Image

```sh
fetch example.com/photo.jpg
```

### Download Instead of Display

```sh
fetch -o photo.jpg example.com/photo.jpg
```

### Force Built-in Decoding

```sh
fetch --image auto example.com/image.png
```

### Disable Image Rendering

```sh
fetch --image off example.com/image.jpg
```

## Troubleshooting

### Image Not Displaying

1. **Check terminal support**: Not all terminals support inline images
2. **Verify format**: Use `--image auto` to test built-in decoding without running external programs
3. **Install adapters**: Install VIPS, ImageMagick, or FFmpeg for more formats
4. **Check terminal size**: Very small terminals may not render properly

### Poor Quality

1. **Use a native protocol terminal**: Kitty, Ghostty, or iTerm2 provide best quality
2. **Check image dimensions**: Very large images are resized
3. **Block character fallback**: Quality is limited with Unicode blocks

### Colors Look Wrong

1. **Terminal color support**: Ensure your terminal supports 24-bit color
2. **tmux/screen**: May reduce color depth
3. **Try built-in decoding**: `--image auto`

### Image Dimensions Too Large

`fetch` limits images to 8192x8192 pixels maximum to prevent memory issues. `fetch` does not render larger images and shows a "dimensions are too large" warning.

## GIF Safety

GIF rendering uses Go's built-in decoder. It does not run external programs,
even when an animation is malformed. Before decoding all frames, `fetch`
checks the animation's block structure and allocation dimensions.

Animation is limited to 128 frames, 8 MiB of source data, 8 MiB of encoded
output, and 16 Mi canvas pixels summed across all frames.
The pixel budget counts the full canvas for each frame, even when a frame
changes only a small rectangle. Animations that exceed these limits, or have
invalid data after a valid first frame, fall back to a still image.

`fetch` re-encodes animations before sending them to the terminal. This removes
comments, unrecognized application extensions, and trailing data. Frame
positions, transparency, disposal methods, and loop counts are preserved.
Frame delays are at least 100 ms to limit playback to 10 frames per second.
This does not guarantee that an animation is safe for photosensitive viewers.
Use `--image off` to disable image display. Terminal security updates remain
important because the terminal must still decode the generated image.

## Limitations

- **Animated GIFs**: Animation is enabled only in iTerm2 with available terminal pixel dimensions; other cases show the first frame
- **Animation sizing**: The terminal scales animated GIFs to fit; still images are resized before transmission
- **Maximum dimensions**: 8192x8192 pixels
- **Adapter stdout**: External adapter output is capped at 64 MiB
- **External adapters**: Each adapter has a deadline, does not inherit stdin, and is terminated with its process tree on cancellation
- **Terminal multiplexers**: tmux and screen may interfere with image protocols

## See Also

- [CLI Reference](cli-reference.md) - Image option details
- [Output Formatting](output-formatting.md) - Other content type handling
- [Configuration](configuration.md) - Default image settings
