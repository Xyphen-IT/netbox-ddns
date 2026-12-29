from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('netbox_ddns', '0015_server_protocol'),
    ]

    operations = [
        migrations.AddField(
            model_name='reversezone',
            name='replace_ptr',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='reversezone',
            name='default_ptr',
            field=models.CharField(blank=True, default='', max_length=255),
            preserve_default=False,
        ),
    ]
