require('dotenv').config();
const { REST, Routes, SlashCommandBuilder } = require('discord.js');

// ⚙️ CONFIG
const TOKEN = process.env.TOKEN;
const CLIENT_ID = process.env.CLIENT_ID;

const commands = [
  new SlashCommandBuilder()
    .setName('setup')
    .setDescription('Affiche le panel Octogone Security')
    .toJSON()
];

const rest = new REST({ version: '10' }).setToken(TOKEN);

(async () => {
  try {
    console.log("🔄 Déploiement des commandes...");

    await rest.put(
      Routes.applicationCommands(CLIENT_ID),
      { body: commands }
    );

    console.log("✅ Commandes déployées !");
  } catch (err) {
    console.error(err);
  }
})();