import { getDb } from '../server/db/database.ts';
import {
  getPrivateJudgeTargetEmail,
  initializePrivateJudgeEnvironment,
  inspectPrivateJudgeEnvironment,
  resetPrivateJudgeEnvironment,
  resolveTargetOwnerAccount,
} from '../server/services/privateJudgeService.ts';

async function main() {
  const args = new Set(process.argv.slice(2));
  const db = getDb();

  if (args.has('--inspect')) {
    const inspection = await inspectPrivateJudgeEnvironment(db);
    console.log(JSON.stringify(inspection, null, 2));
    return;
  }

  const resolved = await resolveTargetOwnerAccount(db);
  if (!resolved) {
    console.error(
      JSON.stringify(
        {
          ok: false,
          error: 'TARGET_ACCOUNT_NOT_FOUND',
          target_email: getPrivateJudgeTargetEmail(),
          message: 'Target account must be registered/signed in first before running offline CLI seeding.',
        },
        null,
        2
      )
    );
    process.exitCode = 1;
    return;
  }

  if (args.has('--reset')) {
    const result = resetPrivateJudgeEnvironment(db, resolved.workspace_owner_id);
    console.log(
      JSON.stringify(
        {
          ok: true,
          action: 'reset',
          owner_user_id: resolved.workspace_owner_id,
          ...result,
        },
        null,
        2
      )
    );
    return;
  }

  const forceReseed = args.has('--reseed');
  const summary = await initializePrivateJudgeEnvironment(db, { forceReseed });
  console.log(
    JSON.stringify(
      {
        ok: true,
        action: forceReseed ? 'reseed' : 'initialize',
        summary,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
