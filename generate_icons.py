"""
Script to generate application icons for SecureShield Antivirus.
Generates icons in multiple sizes and saves them in the assets/icons directory.
"""
import os
from PIL import Image, ImageDraw, ImageFont
import math

# Create output directory if it doesn't exist
os.makedirs('assets/icons', exist_ok=True)

def create_shield_icon(size, bg_color=(240, 240, 240), shield_color=(65, 105, 225), 
                     check_color=(50, 205, 50), border_color=(30, 144, 255)):
    """Create a shield icon with a checkmark."""
    # Create a new image with transparent background
    img = Image.new('RGBA', (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)
    
    # Calculate padding and dimensions
    padding = size * 0.15
    width = height = size - (2 * padding)
    x, y = padding, padding
    
    # Draw the shield shape (a simple shield with rounded bottom)
    shield_points = [
        (x + width/2, y),  # Top center
        (x + width, y + height/3),  # Right top
        (x + width, y + 2*height/3),  # Right bottom
        (x + width/2, y + height),  # Bottom center (point)
        (x, y + 2*height/3),  # Left bottom
        (x, y + height/3),  # Left top
    ]
    
    # Draw the shield with border
    border_width = max(2, size * 0.05)
    draw.polygon(shield_points, fill=shield_color, outline=border_color, width=int(border_width))
    
    # Draw a checkmark in the center
    if size > 16:  # Only draw checkmark for larger icons
        check_size = size * 0.3
        check_x = size / 2 - check_size / 3
        check_y = size / 2 - check_size / 6
        
        # Draw checkmark
        draw.line([
            (check_x, check_y + check_size/2),
            (check_x + check_size/3, check_y + check_size),
            (check_x + check_size, check_y)
        ], fill=check_color, width=int(border_width*1.5), joint='curve')
    
    return img

def generate_icons():
    """Generate icons in multiple sizes."""
    sizes = [16, 24, 32, 48, 64, 128, 256, 512]
    
    for size in sizes:
        # Create the icon
        icon = create_shield_icon(size)
        
        # Save as PNG
        icon_path = f'assets/icons/icon_{size}x{size}.png'
        icon.save(icon_path, 'PNG')
        print(f'Generated {icon_path}')
        
        # For Windows, also save as ICO (only for specific sizes)
        if size in [16, 32, 48, 64, 128, 256]:
            ico_path = f'assets/icons/icon_{size}.ico'
            icon.save(ico_path, 'ICO', sizes=[(size, size)])
            print(f'Generated {ico_path}')
    
    # Create a multi-size ICO file for Windows
    print('\nGenerating multi-size ICO file...')
    icon_sizes = [(16, 16), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]
    icons = [create_shield_icon(size[0]) for size in icon_sizes]
    
    # Save as multi-size ICO
    ico_path = 'assets/icons/app_icon.ico'
    icons[0].save(ico_path, 'ICO', sizes=icon_sizes)
    print(f'Generated {ico_path}')
    
    # Also create a high-res PNG for macOS/Linux
    png_path = 'assets/icons/app_icon.png'
    create_shield_icon(512).save(png_path, 'PNG')
    print(f'Generated {png_path}')
    
    print('\nIcons generated successfully!')

if __name__ == '__main__':
    print('Generating SecureShield Antivirus icons...')
    generate_icons()
