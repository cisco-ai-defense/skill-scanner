class SkillScanner < Formula
  include Language::Python::Virtualenv

  desc "Security scanner for AI Agent Skills and MCP servers"
  homepage "https://github.com/cisco-ai-defense/skill-scanner"
  url "https://files.pythonhosted.org/packages/3e/99/501eef40861e9eb62cf7daba08d7a51390c5fbb3040033fd4ec6049e40f1/cisco_ai_skill_scanner-2.3.4.tar.gz"
  sha256 "f4a216ab4776be163bfad9ca33990ac3bf0e86741a0bed619028c605b72d0d12"
  license "Apache-2.0"

  depends_on macos: :sonoma
  depends_on "go" => :build
  depends_on "python@3.12"

  # Prebuilt Rust extensions (jiter, litellm's bridge) carry @rpath install
  # names and no header room for Homebrew's absolute rewrite. Python loads
  # extension modules by path, so keep their IDs as built.
  preserve_rpath

  on_arm do
    resource "cel-helper" do
      url "https://files.pythonhosted.org/packages/a1/cf/e60eae7983b796dee4d2308edd095901a448f38bee83ce5881077372aa40/cisco_ai_skill_scanner-2.3.4-cp311.cp312.cp313.cp314-none-macosx_13_0_arm64.whl"
      sha256 "ee61f7ab5971bea7d37e37d9321bfcb2439b519bbd702fe119f98083e5a1b77f"
    end
    resource "aiohappyeyeballs" do
      url "https://files.pythonhosted.org/packages/71/43/1947f06babed6b3f1d7f38b0c767f52df66bfb2bc10b468c4a7de9eceff2/aiohappyeyeballs-2.7.1-py3-none-any.whl", using: :nounzip
      sha256 "9243213661e29250eb41368e5daa826fc017156c3b8a11440826b2e3ed376472"
    end
    resource "aiohttp" do
      url "https://files.pythonhosted.org/packages/68/30/173960c42b05a6c59f7558e4b12a4b0d9ba376cf6aa9bde7f9e08a30ca8d/aiohttp-3.14.5-py3-none-any.whl", using: :nounzip
      sha256 "efc21a454892828368b11c2c780de0ff8bc991f73f6b99c6b66e56205470929b"
    end
    resource "aiosignal" do
      url "https://files.pythonhosted.org/packages/fb/76/641ae371508676492379f16e2fa48f4e2c11741bd63c48be4b12a6b09cba/aiosignal-1.4.0-py3-none-any.whl", using: :nounzip
      sha256 "053243f8b92b990551949e63930a839ff0cf0b0ebbe0597b0f3fb19e1a0fe82e"
    end
    resource "annotated-doc" do
      url "https://files.pythonhosted.org/packages/5e/b1/9530d6bee606979d54501adcc767d958a38929827f11a524b0d93429d2ad/annotated_doc-0.0.7-py3-none-any.whl", using: :nounzip
      sha256 "6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6"
    end
    resource "annotated-types" do
      url "https://files.pythonhosted.org/packages/99/91/8acff4f5e50511b911bbccb72b8628a49c68ce14148cd9f6431094859a90/annotated_types-0.8.0-py3-none-any.whl", using: :nounzip
      sha256 "f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0"
    end
    resource "anthropic" do
      url "https://files.pythonhosted.org/packages/2f/1a/b1bd30cda3790557e8791bec5922a6ec8fabb6fa8b008c76a39cf7be6152/anthropic-0.125.0-py3-none-any.whl", using: :nounzip
      sha256 "3486013602eca76d8b12540764e53654f02cf4951110bca86cf06e67428a9f21"
    end
    resource "anyio" do
      url "https://files.pythonhosted.org/packages/a9/16/7757fb84c819accc7d7e9af5291b261e4abb8627ee040f99e7d35ef2457a/anyio-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026"
    end
    resource "attrs" do
      url "https://files.pythonhosted.org/packages/64/b4/17d4b0b2a2dc85a6df63d1157e028ed19f90d4cd97c36717afef2bc2f395/attrs-26.1.0-py3-none-any.whl", using: :nounzip
      sha256 "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"
    end
    resource "boto3" do
      url "https://files.pythonhosted.org/packages/31/78/143cd0a9182a967fd55ba17441d4d34c681b4060bdab40c5f8d7f7053443/boto3-1.45.5-py3-none-any.whl", using: :nounzip
      sha256 "2c409a88c1da3402fbd6d0db87dc4bd77d0815b4ae95f9dc8a79cd7164900b82"
    end
    resource "botocore" do
      url "https://files.pythonhosted.org/packages/0b/39/c2b410dfe5b0dec393efd422091fa9c92000ac1b75a4e9489c44e1e8c011/botocore-1.45.5-py3-none-any.whl", using: :nounzip
      sha256 "61c8dfd2c779b772305c3abb41f070424215eec602fb6ef2449ae5843982c3e4"
    end
    resource "cachetools" do
      url "https://files.pythonhosted.org/packages/36/4b/7d68cdacd9a19501d2adf5d3a1f67e8cc841b807492a85dc56fd3a75d104/cachetools-7.3.6-py3-none-any.whl", using: :nounzip
      sha256 "93d62f8014df81de88139ebf3dff42534e0d448f69369d1817d9f4eca11f0162"
    end
    resource "certifi" do
      url "https://files.pythonhosted.org/packages/6d/39/5eec3296860b94ac20bb8ed807725b88f6adfab3f343df592afd975f5f86/certifi-2026.11.20-py3-none-any.whl", using: :nounzip
      sha256 "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f"
    end
    resource "cffi" do
      url "https://files.pythonhosted.org/packages/54/7d/16e5a096677b5e313ca80cd5e5170efa3ea44624a82bb111925522da64b1/cffi-2.1.1-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "f81b3b8f3d4e343550fa4baa0e479bba9f2d29ce9c2e9b51d1ce1718d7442fcf"
    end
    resource "charset-normalizer" do
      url "https://files.pythonhosted.org/packages/d2/0d/07ab8eb9b7015274353eac2add4067bde1ab1b51912bbae505392905eedd/charset_normalizer-3.5.3-py3-none-any.whl", using: :nounzip
      sha256 "96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132"
    end
    resource "click" do
      url "https://files.pythonhosted.org/packages/31/7d/164b7ffc8624fe9efb4221bf9af485d5c1e41b9ae118045d2b6dc5457d8b/click-8.5.1-py3-none-any.whl", using: :nounzip
      sha256 "8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37"
    end
    resource "colorclass" do
      url "https://files.pythonhosted.org/packages/30/b6/daf3e2976932da4ed3579cff7a30a53d22ea9323ee4f0d8e43be60454897/colorclass-2.2.2-py2.py3-none-any.whl", using: :nounzip
      sha256 "6f10c273a0ef7a1150b1120b6095cbdd68e5cf36dfd5d0fc957a2500bbf99a55"
    end
    resource "confusable-homoglyphs" do
      url "https://files.pythonhosted.org/packages/c5/6e/c0fcbb7d341a46cf4241a6aa9e6a737734f0657521fc1bcd074953fe4eea/confusable_homoglyphs-3.3.1-py2.py3-none-any.whl", using: :nounzip
      sha256 "84c92cb79dc7f55aa290d0762b2349abd8dee4c16fbe6f99eac978d394e2e6a1"
    end
    resource "cryptography" do
      url "https://files.pythonhosted.org/packages/49/7f/8e4e67c45d820ac683a7c99e0542f2f2a30cc7431f1233bda41669edbd29/cryptography-51.0.1-cp311-abi3-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "bd30acaa76c9f3a0037cb2a9250558bf207b98b9fc97dc1322654986f8a789c2"
    end
    resource "distro" do
      url "https://files.pythonhosted.org/packages/12/b3/231ffd4ab1fc9d679809f356cebee130ac7daa00d6d6f3206dd4fd137e9e/distro-1.9.0-py3-none-any.whl", using: :nounzip
      sha256 "7bffd925d65168f85027d8da9af6bddab658135b840670a223589bc0c8ef02b2"
    end
    resource "docstring-parser" do
      url "https://files.pythonhosted.org/packages/a7/5f/ed01f9a3cdffbd5a008556fc7b2a08ddb1cc6ace7effa7340604b1d16699/docstring_parser-0.18.0-py3-none-any.whl", using: :nounzip
      sha256 "b3fcbed555c47d8479be0796ef7e19c2670d428d72e96da63f3a40122860374b"
    end
    resource "easygui" do
      url "https://files.pythonhosted.org/packages/8e/a7/b276ff776533b423710a285c8168b52551cb2ab0855443131fdc7fd8c16f/easygui-0.98.3-py2.py3-none-any.whl", using: :nounzip
      sha256 "33498710c68b5376b459cd3fc48d1d1f33822139eb3ed01defbc0528326da3ba"
    end
    resource "fastapi" do
      url "https://files.pythonhosted.org/packages/5e/96/f77bb3a0a3fdaa6877bbe4cebf2b9792e495a267c3ded1483fe73f296b58/fastapi-0.168.3-py3-none-any.whl", using: :nounzip
      sha256 "8e53f25ff06f116f30b2478938bce798b8456b2c0ae0d3ef91939ae423226fcb"
    end
    resource "fastuuid" do
      url "https://files.pythonhosted.org/packages/02/a2/e78fcc5df65467f0d207661b7ef86c5b7ac62eea337c0c0fcedbeee6fb13/fastuuid-0.14.0-cp312-cp312-macosx_10_12_x86_64.macosx_11_0_arm64.macosx_10_12_universal2.whl", using: :nounzip
      sha256 "77e94728324b63660ebf8adb27055e92d2e4611645bf12ed9d88d30486471d0a"
    end
    resource "filelock" do
      url "https://files.pythonhosted.org/packages/98/67/9a25620cfe8714d1cbc824dfa137726f51c3f96907d03481d59dc4b9a826/filelock-4.7.0-py3-none-any.whl", using: :nounzip
      sha256 "4683ff145006a0a568ae9ebcacedab5b7c36974ff1852beb8d24eb543b68769b"
    end
    resource "flatbuffers" do
      url "https://files.pythonhosted.org/packages/e6/7f/bcc7654037a71c703a330be75a85a76b0b548c8d0edbfe092a662d268724/flatbuffers-26.12.11-py3-none-any.whl", using: :nounzip
      sha256 "d66fbef33012bcb895eed8254f91ced8c3d5ef4ed6019ae3fe96195edd53e6b3"
    end
    resource "frozenlist" do
      url "https://files.pythonhosted.org/packages/9a/9a/e35b4a917281c0b8419d4207f4334c8e8c5dbf4f3f5f9ada73958d937dcc/frozenlist-1.8.0-py3-none-any.whl", using: :nounzip
      sha256 "0c18a16eab41e82c295618a77502e17b195883241c563b00f0aa5106fc4eaa0d"
    end
    resource "fsspec" do
      url "https://files.pythonhosted.org/packages/6c/c0/a98505f18594f1bce828bb159cec0fcf9860562f1a2c85913409fc8f3d9e/fsspec-2026.9.0-py3-none-any.whl", using: :nounzip
      sha256 "8dd6e646e99ea382bd85f97a45e6b526a442d79423a7dc673f1e2756d05fcb5f"
    end
    resource "h11" do
      url "https://files.pythonhosted.org/packages/04/4b/29cac41a4d98d144bf5f6d33995617b185d14b22401f75ca86f384e87ff1/h11-0.16.0-py3-none-any.whl", using: :nounzip
      sha256 "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86"
    end
    resource "h2" do
      url "https://files.pythonhosted.org/packages/7e/22/e85faf23bd72a92d1921e37d674ca56eb298a3c8be31fdecef0ff2b3aaac/h2-4.4.1-py3-none-any.whl", using: :nounzip
      sha256 "0e25f1462b23c9cb82d9eb02e28bc706dac2a68cb457c6a0d74d63c8a2a5d0e6"
    end
    resource "hatch-vcs" do
      url "https://files.pythonhosted.org/packages/5f/48/1f85cee4b7b4f40b9b814b1febbc661bda6ced9649e410a0b74f6e415dd0/hatch_vcs-0.5.0-py3-none-any.whl", using: :nounzip
      sha256 "b49677dbdc597460cc22d01b27ab3696f5e16a21ecf2700fb01bc28e1f2a04a7"
    end
    resource "hatchling" do
      url "https://files.pythonhosted.org/packages/32/64/4afe5dd77b2939a93e8c9513f8082dbd049ecba9c1484a379a0f6ae29d6b/hatchling-1.33.0-py3-none-any.whl", using: :nounzip
      sha256 "415290b84f464d2884303fca8974d38e7b85579069fab02a15db0828fbb1446d"
    end
    resource "hf-xet" do
      url "https://files.pythonhosted.org/packages/9a/81/e58d9a7790b05d6a8cbcc542780ebef1683595b67a7be077454693d609e8/hf_xet-1.8.2-cp38-abi3-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "64917f32e5e92494afec745d5cdaddf0cd9a3dbb7939eeb1b223c5a5e108457e"
    end
    resource "hpack" do
      url "https://files.pythonhosted.org/packages/71/b4/4a9fcfb2aef6ba44d9073ecd301443aa00b3dac95de5619f2a7de7ec8a91/hpack-4.2.0-py3-none-any.whl", using: :nounzip
      sha256 "858ac0b02280fa582b5080d68db0899c62a80375e0e5413a74970c5e518b6986"
    end
    resource "httpcore" do
      url "https://files.pythonhosted.org/packages/7e/f5/f66802a942d491edb555dd61e3a9961140fd64c90bce1eafd741609d334d/httpcore-1.0.9-py3-none-any.whl", using: :nounzip
      sha256 "2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55"
    end
    resource "httpcore2" do
      url "https://files.pythonhosted.org/packages/3a/99/f09b0debe5548a1c72bda118309d664b281d463670d7afc54094e21784ab/httpcore2-2.18.1-py3-none-any.whl", using: :nounzip
      sha256 "7efa2a2bb6ee1c499859276252e65083b7ac434f9781a96c9a6d7178b9eec252"
    end
    resource "httptools" do
      url "https://files.pythonhosted.org/packages/da/ed/0916b8b7ebd1deeaf22acba71b68c57b4b6b69aa1918f3812dea208b4276/httptools-0.9.0-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "f9ccc9884241efceb4547a92955d128574c864681f11b7ea3ecbde295fafbe8b"
    end
    resource "httpx" do
      url "https://files.pythonhosted.org/packages/82/c6/dddba524648da23345e446e6413530474e19e44122dba752d34ae7c4ae57/httpx-0.29.0-py3-none-any.whl", using: :nounzip
      sha256 "6734dcf742ced6e8018e45d3f9f7728975b6b3e1085a24f3e2c056069d858bd1"
    end
    resource "httpx2" do
      url "https://files.pythonhosted.org/packages/ec/bc/be583006efe6a5bd50d64d3bbbea90d2bd42a5541868eda4d13359e17d18/httpx2-2.18.1-py3-none-any.whl", using: :nounzip
      sha256 "72412b3d2491b60287ed0d261b197e3b1b884212a2054925cc486a8f3d878372"
    end
    resource "huggingface-hub" do
      url "https://files.pythonhosted.org/packages/3f/46/7eaf352186f0255785a32016ea418f1f8a835b660a91c2cf14af70474ed5/huggingface_hub-2.8.0-py3-none-any.whl", using: :nounzip
      sha256 "e70940e7dda7b2c49d5bfe521d380501322ba9b96c33745318ffd902793c5ad6"
    end
    resource "hyperframe" do
      url "https://files.pythonhosted.org/packages/3c/9b/fdd8ecd75ecb096ca69ee56962c0cf6a91cf4e6f20a1c3a9c6e524bc54b0/hyperframe-6.2.0-py3-none-any.whl", using: :nounzip
      sha256 "85989d88c5a03aefbd2188baabf662dd7940f8039d4d8196ebd69b36958f9046"
    end
    resource "idna" do
      url "https://files.pythonhosted.org/packages/30/a7/caf58945e4b58d65a2e1600a58874c054186ed409c4ea39de423a0862dcb/idna-3.22-py3-none-any.whl", using: :nounzip
      sha256 "31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4"
    end
    resource "importlib-metadata" do
      url "https://files.pythonhosted.org/packages/7d/f9/97f2ca8bb3ec6e4b1d64f983ebe98b9a192faddff67fac3d6303a537e670/importlib_metadata-8.9.0-py3-none-any.whl", using: :nounzip
      sha256 "e0f761b6ea91ced3b0844c14c9d955224d538105921f8e6754c00f6ca79fba7f"
    end
    resource "Jinja2" do
      url "https://files.pythonhosted.org/packages/62/a1/3d680cbfd5f4b8f15abc1d571870c5fc3e594bb582bc3b64ea099db13e56/jinja2-3.1.6-py3-none-any.whl", using: :nounzip
      sha256 "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67"
    end
    resource "jiter" do
      url "https://files.pythonhosted.org/packages/9f/28/b1f7ace90a074ebe9f6ee2aa666283deefc58b5f0403e21352bd5d7b4d45/jiter-0.21.0-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "15673c35b3069096c060ea477e231b97239c61cf8cd108ea49c280347d80611f"
    end
    resource "jmespath" do
      url "https://files.pythonhosted.org/packages/14/2f/967ba146e6d58cf6a652da73885f52fc68001525b4197effc174321d70b4/jmespath-1.1.0-py3-none-any.whl", using: :nounzip
      sha256 "a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64"
    end
    resource "jsonschema" do
      url "https://files.pythonhosted.org/packages/69/90/f63fb5873511e014207a475e2bb4e8b2e570d655b00ac19a9a0ca0a385ee/jsonschema-4.26.0-py3-none-any.whl", using: :nounzip
      sha256 "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"
    end
    resource "jsonschema-specifications" do
      url "https://files.pythonhosted.org/packages/41/45/1a4ed80516f02155c51f51e8cedb3c1902296743db0bbc66608a0db2814f/jsonschema_specifications-2025.9.1-py3-none-any.whl", using: :nounzip
      sha256 "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"
    end
    resource "linkify-it-py" do
      url "https://files.pythonhosted.org/packages/fe/e2/e26daa8172ea1ca04bb6e1f54985f3089b5b1a565de84a0a1b7e28a91c3d/linkify_it_py-2.2.3-py3-none-any.whl", using: :nounzip
      sha256 "6f559c39c0a40dcb935f3b1e98c7ee6c82d9f1fe6da4d17bdc7be6276b1a647f"
    end
    resource "litellm" do
      url "https://files.pythonhosted.org/packages/f6/25/8c9dc263fdbeffa167b0b87bc1d811c8cb5fd7343e8bde30053ec4aba987/litellm-1.114.2-cp310-abi3-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "0b500f31a8427e2581d95be5d0ca5b0a824ae14f349877dc9b26fb75984bd36e"
    end
    resource "magika" do
      url "https://files.pythonhosted.org/packages/93/eb/24d94db0530029649b266ec3ca8221c07f2754f56046181f13237d2518f5/magika-1.0.3-py3-none-any.whl", using: :nounzip
      sha256 "938d8e033953f2ddeb8c35dc423aa289ca116bfa7a71a778f6e77460f9025803"
    end
    resource "markdown-it-py" do
      url "https://files.pythonhosted.org/packages/18/9e/fe8e0e95757f448e97099819bdfcd0efeea28b85abb4944c13fa9165fe16/markdown_it_py-4.4.0-py3-none-any.whl", using: :nounzip
      sha256 "54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad"
    end
    resource "MarkupSafe" do
      url "https://files.pythonhosted.org/packages/a2/f0/d6613774d86fbf6d145751d43c59875e47a6f9f17daee0aef173bd36d90e/markupsafe-3.0.4-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "0930db9bdc62d22944e10b066448bb65dc9abe9112880c7cab8da54db4284d5f"
    end
    resource "mdit-py-plugins" do
      url "https://files.pythonhosted.org/packages/14/48/4e237c2bdf843b527a6f5ef23681974335ff92653b5729290d9d44539916/mdit_py_plugins-0.8.0-py3-none-any.whl", using: :nounzip
      sha256 "f8a0ef23a46fd7f647512f9df77b66aefeabd9909ac0fa384ccfa5619c06f31d"
    end
    resource "mdurl" do
      url "https://files.pythonhosted.org/packages/b3/38/89ba8ad64ae25be8de66a6d463314cf1eb366222074cfda9ee839c56a4b4/mdurl-0.1.2-py3-none-any.whl", using: :nounzip
      sha256 "84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8"
    end
    resource "msoffcrypto-tool" do
      url "https://files.pythonhosted.org/packages/2e/6b/2565bec54ff58538587358adf379d40ce323a4a63b6b07f43fc6e30349ce/msoffcrypto_tool-6.1.2-py3-none-any.whl", using: :nounzip
      sha256 "8fdacbde6c57ba0b3b04eee8c18846da13c939bbdc74510d9feb6aade4b46584"
    end
    resource "multidict" do
      url "https://files.pythonhosted.org/packages/ec/38/b3f8b95b76e9d02532d6fffce4ff475ab2e0968b9d25fbcb1041424f5fac/multidict-7.3.0-py3-none-any.whl", using: :nounzip
      sha256 "d1d864bdcc5bc0e1cbd1d0c2a4ade7ce7e5474955440a60fb1fd6d0196657fdb"
    end
    resource "numpy" do
      url "https://files.pythonhosted.org/packages/5c/f4/06db317e93dd6d618786004c1761214b113832bb77294c8513776956702a/numpy-2.5.5-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "b96e9ee49ccbdb5676359f852a4497f7a9c5df6c377d8877f5330d6fd3ff42e4"
    end
    resource "olefile" do
      url "https://files.pythonhosted.org/packages/17/d3/b64c356a907242d719fc668b71befd73324e47ab46c8ebbbede252c154b2/olefile-0.47-py2.py3-none-any.whl", using: :nounzip
      sha256 "543c7da2a7adadf21214938bb79c83ea12b473a4b6ee4ad4bf854e7715e13d1f"
    end
    resource "oletools" do
      url "https://files.pythonhosted.org/packages/ac/ff/05257b7183279b80ecec6333744de23f48f0faeeba46c93e6d13ce835515/oletools-0.60.2-py2.py3-none-any.whl", using: :nounzip
      sha256 "72ad8bd748fd0c4e7b5b4733af770d11543ebb2bf2697455f99f975fcd50cc96"
    end
    resource "onnxruntime" do
      url "https://files.pythonhosted.org/packages/6f/a4/480cd367bc135dd9951c89d461cc6af6be9302cd2ce91e231f6cb0e7ee1b/onnxruntime-1.32.0-cp312-cp312-macosx_14_0_arm64.whl", using: :nounzip
      sha256 "d52510bbbcc880c13b826f7d75cdf33ac5cf0bb864d960000fc29ce73f0cb83e"
    end
    resource "openai" do
      url "https://files.pythonhosted.org/packages/64/a8/bb76c7356de8ad57f59d5ff993d434df0607f07f08bcc9c9a5c275e399c0/openai-2.54.0-py3-none-any.whl", using: :nounzip
      sha256 "89089789197ccdb87f173a03145ed1598d00795220c93e96cf712b1cbf5e5f2b"
    end
    resource "opentelemetry-api" do
      url "https://files.pythonhosted.org/packages/df/7a/5fb1f2575720f2eede57a24fa0b30a44b12e38d3ca1ca1268a4df2b6475b/opentelemetry_api-1.46.2-py3-none-any.whl", using: :nounzip
      sha256 "fabde235081afc2c5a5203d5df75e15297720295c423a6258ac729b60d6ac15e"
    end
    resource "packaging" do
      url "https://files.pythonhosted.org/packages/ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56/packaging-26.4-py3-none-any.whl", using: :nounzip
      sha256 "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"
    end
    resource "pathspec" do
      url "https://files.pythonhosted.org/packages/f1/d9/7fb5aa316bc299258e68c73ba3bddbc499654a07f151cba08f6153988714/pathspec-1.1.1-py3-none-any.whl", using: :nounzip
      sha256 "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189"
    end
    resource "pcodedmp" do
      url "https://files.pythonhosted.org/packages/ba/72/b380fb5c89d89c3afafac8cf02a71a45f4f4a4f35531ca949a34683962d1/pcodedmp-1.2.6-py2.py3-none-any.whl", using: :nounzip
      sha256 "4441f7c0ab4cbda27bd4668db3b14f36261d86e5059ce06c0828602cbe1c4278"
    end
    resource "pdfid" do
      url "https://files.pythonhosted.org/packages/29/48/9ba402d773ffac76515720f98f3a01a2802737b6a2b75cac1fb8ba269a7a/pdfid-1.1.3-py3-none-any.whl", using: :nounzip
      sha256 "9b9b72145a81759c6e9f327eb0e115a30a3fbd140fa5bd5da0d1956ec4c9f65a"
    end
    resource "platformdirs" do
      url "https://files.pythonhosted.org/packages/f3/6a/0fa5bfa0587d7d9285b6d07bfbd1b27bd73cfd934119bd58998e77550c4d/platformdirs-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "b1e850499b77dd0c1d949a34c72f54efa964c59e66eb94bcc9ea05ceeb33dc18"
    end
    resource "pluggy" do
      url "https://files.pythonhosted.org/packages/40/9e/2b38731e0fc536806f16490e1a12d7f0dc2a1235aa8cc07bcc75416a7daa/pluggy-1.7.0-py3-none-any.whl", using: :nounzip
      sha256 "7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec"
    end
    resource "propcache" do
      url "https://files.pythonhosted.org/packages/f5/cd/785c64ed382f3f04201870267b02783f63b4678c2acfddc177a3ebcc2727/propcache-0.5.4-py3-none-any.whl", using: :nounzip
      sha256 "62c60aec739ed00124573cce1178138fd690c7676352d67a37328c1cf51d7468"
    end
    resource "protobuf" do
      url "https://files.pythonhosted.org/packages/c4/72/02445137af02769918a93807b2b7890047c32bfb9f90371cbc12688819eb/protobuf-6.33.6-py3-none-any.whl", using: :nounzip
      sha256 "77179e006c476e69bf8e8ce866640091ec42e1beb80b213c3900006ecfba6901"
    end
    resource "pycparser" do
      url "https://files.pythonhosted.org/packages/b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf/pycparser-3.12-py3-none-any.whl", using: :nounzip
      sha256 "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e"
    end
    resource "pydantic" do
      url "https://files.pythonhosted.org/packages/8a/8c/824a686c4ba815ddb0722f9e66272088bccd4e1ae1d2f7015375e4a4fc7f/pydantic-2.14.4-py3-none-any.whl", using: :nounzip
      sha256 "653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc"
    end
    resource "pydantic_core" do
      url "https://files.pythonhosted.org/packages/9f/6f/4e172894c2a4ca3bacd6c5f823ea5576df25eafe7593ffeb3576895b92aa/pydantic_core-2.50.5-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "a9bcf23628860d5a90cacdc188ee3b7d0547a38eb985214f03e7002a6ca0e558"
    end
    resource "pydantic-settings" do
      url "https://files.pythonhosted.org/packages/d3/35/b4540541f66c9bd9508e44e1147af2032a43bed1f279a696c22dfa4e0e4e/pydantic_settings-2.16.4-py3-none-any.whl", using: :nounzip
      sha256 "4847e7bee4579e8cc3c74beb22e462807270811e6aaadb4d07271a481e9daa75"
    end
    resource "Pygments" do
      url "https://files.pythonhosted.org/packages/71/46/17f022dd3e953bf20a04a028a21ec746d942f8d2af30fa0f124fa0e6a684/pygments-2.21.0-py3-none-any.whl", using: :nounzip
      sha256 "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9"
    end
    resource "PyJWT" do
      url "https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl", using: :nounzip
      sha256 "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"
    end
    resource "pyparsing" do
      url "https://files.pythonhosted.org/packages/ec/8b/ce4d6756098c77d74e9a6d7c9c3f705d72c66f9e05f4af7a0305c6a2dbb3/pyparsing-3.3.4-py3-none-any.whl", using: :nounzip
      sha256 "908d480b884e4c8418067f47abf4c4a90ac920b2b4e9436d6ca18080337b2dac"
    end
    resource "python-dateutil" do
      url "https://files.pythonhosted.org/packages/2f/a9/52b89563d154433d79b51ed1eb4842bf7334cb2696891a7fe135618853d7/python_dateutil-4.0.0-py3-none-any.whl", using: :nounzip
      sha256 "a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c"
    end
    resource "python-dotenv" do
      url "https://files.pythonhosted.org/packages/60/d1/38f3a3405989a89ac18390803e70c6ad7c7760da4f9b83cbeca0c44a0c72/python_dotenv-1.2.4-py3-none-any.whl", using: :nounzip
      sha256 "42269a8a5b3fd54ffa6f3d84b18abed50064717576b4ecf03dc4a55d8aa04fdc"
    end
    resource "python-frontmatter" do
      url "https://files.pythonhosted.org/packages/a6/a3/17c284b4f4d8ad50f0f9ba70ad8fcc35c777aeafcdbbffdd91bbdc5ab379/python_frontmatter-1.3.0-py3-none-any.whl", using: :nounzip
      sha256 "9f7dd9260bec99044219159a329f64f039087f9d1a2124c9442556f2fe6f82ec"
    end
    resource "python-multipart" do
      url "https://files.pythonhosted.org/packages/ba/0c/7cac656d268ae5b1c7626759d5481e1235656c6dfd21db32d0c8cdd9f066/python_multipart-0.0.37-py3-none-any.whl", using: :nounzip
      sha256 "d5b93904aa435d764f9fe8136daf870671aeaba51655be8c1112131bfe8369cd"
    end
    resource "PyYAML" do
      url "https://files.pythonhosted.org/packages/b1/7a/7f92e1d4288a0b20e2657a2438b3d1df8a07bc3c65dc16eed469a0e7bf7e/pyyaml-6.0.5-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "33484b3c959ab405a3b120f664b0d8eb6aeae302b4e3fe3eab0e558d9eac7b5c"
    end
    resource "referencing" do
      url "https://files.pythonhosted.org/packages/2c/58/ca301544e1fa93ed4f80d724bf5b194f6e4b945841c5bfd555878eea9fcb/referencing-0.37.0-py3-none-any.whl", using: :nounzip
      sha256 "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"
    end
    resource "regex" do
      url "https://files.pythonhosted.org/packages/cd/08/daa2197201156fbf42e1777f1654539e335cdd3e95c1fc083f8e4f0dbd5e/regex-2026.12.19-cp312-cp312-macosx_10_13_universal2.whl", using: :nounzip
      sha256 "41373e7c1eb89d2a3e1447cd6e0825231892f1b93e45c0e8147a3ba85a24a671"
    end
    resource "requests" do
      url "https://files.pythonhosted.org/packages/a0/f4/c67b0b3f1b9245e8d266f0f112c500d50e5b4e83cb6f3b71b6528104182a/requests-2.34.2-py3-none-any.whl", using: :nounzip
      sha256 "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0"
    end
    resource "rich" do
      url "https://files.pythonhosted.org/packages/b3/76/6d163cfac87b632216f71879e6b2cf17163f773ff59c00b5ff4900a80fa3/rich-14.3.4-py3-none-any.whl", using: :nounzip
      sha256 "07e7adb4690f68864777b1450859253bed81a99a31ac321ac1817b2313558952"
    end
    resource "rpds-py" do
      url "https://files.pythonhosted.org/packages/90/81/ac6a0d064982251856ce009c9e1dd51a34110b3c055aa7d1aad18b4899a3/rpds_py-2026.9.1-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "e21c1429e205828ea886a2293a4a2c8e01f4c25d9893ca330e97a6cf73f52e7b"
    end
    resource "s3transfer" do
      url "https://files.pythonhosted.org/packages/8a/ed/8594f59638e7c96391c6faa86ed7ff69c08ee18cc384af3cfcb374b711ab/s3transfer-0.19.4-py3-none-any.whl", using: :nounzip
      sha256 "9c2dbe1969cf080cbe1da01a99e96875c790dd4c98cfcc87b6f78a88b7b1d34b"
    end
    resource "setuptools" do
      url "https://files.pythonhosted.org/packages/ef/55/6dc6d6bb953bdfc52519a0059592c52b6e3b8ad51cf8256dffceb55b0610/setuptools-84.2.1-py3-none-any.whl", using: :nounzip
      sha256 "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"
    end
    resource "setuptools-scm" do
      url "https://files.pythonhosted.org/packages/da/f5/54538a1f17ea753c42b0928dc2e62986d463f8c393340b9a1e602f2d4dd9/setuptools_scm-10.3.4-py3-none-any.whl", using: :nounzip
      sha256 "82f34c3e3084fc2b57d397200637cc13f2338004052d2fee47baa5f0e902464e"
    end
    resource "sniffio" do
      url "https://files.pythonhosted.org/packages/e9/44/75a9c9421471a6c4805dbf2356f7c181a29c1879239abab1ea2cc8f38b40/sniffio-1.3.1-py3-none-any.whl", using: :nounzip
      sha256 "2f6da418d1f1e0fddd844478f41680e794e6051915791a034ff65e5f100525a2"
    end
    resource "starlette" do
      url "https://files.pythonhosted.org/packages/4f/c5/fe416a5a1e7666ad242bfe3fc875a3e0bc41636d0dbe55392ea6cabdda36/starlette-1.11.2-py3-none-any.whl", using: :nounzip
      sha256 "90b90d0111f9dee1411d613b4a57efb31e6cd8c3f506efddd5f7b15dd32e1aa1"
    end
    resource "tabulate" do
      url "https://files.pythonhosted.org/packages/99/55/db07de81b5c630da5cbf5c7df646580ca26dfaefa593667fc6f2fe016d2e/tabulate-0.10.0-py3-none-any.whl", using: :nounzip
      sha256 "f0b0622e567335c8fabaaa659f1b33bcb6ddfe2e496071b743aa113f8774f2d3"
    end
    resource "textual" do
      url "https://files.pythonhosted.org/packages/fb/be/35261223d9416a0751cdff1c7b4a6f881387218a12d439fe22fefebc8c04/textual-8.2.8-py3-none-any.whl", using: :nounzip
      sha256 "267375fd402dc8d981457212efa71f0e3365fd17bba144ba9bb3ed7563cb374a"
    end
    resource "tiktoken" do
      url "https://files.pythonhosted.org/packages/69/9f/fe6b1aca23331aa5271df5a4bd07bf68a7059254d47faee1b8272592a777/tiktoken-0.14.0-cp312-cp312-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "d6cebe67765569df3dafac8474e4eccf5c19d24140492567a5e58a11445732a4"
    end
    resource "tokenizers" do
      url "https://files.pythonhosted.org/packages/b2/72/01e49f032bb346e5aaf06c10c74fe8aeec847173adbadd66eb7c53054bf2/tokenizers-0.23.3-cp310-abi3-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "68649e97d5b43c44c031d8d848874a6eecae8f8fe40ea989aa777a5a83aca716"
    end
    resource "tomlkit" do
      url "https://files.pythonhosted.org/packages/c3/49/6b0a22e69c844c0b18cb66c206bdd791693d0cf845badc5f84e6448f2192/tomlkit-0.15.3-py3-none-any.whl", using: :nounzip
      sha256 "a83ce6de3b648e68dd9b50aabadad749ba823eb58b1d026f3c0a283c4767a9c1"
    end
    resource "tqdm" do
      url "https://files.pythonhosted.org/packages/62/3b/1be88874b4a3ba59026e1eb28bf3a1e9b56641162e86cbfd38baeb3282d9/tqdm-4.70.2-py3-none-any.whl", using: :nounzip
      sha256 "5420da0446299e28e4ffacbf567e78f76c304202c830ce2d8333284137ec592e"
    end
    resource "trove-classifiers" do
      url "https://files.pythonhosted.org/packages/30/81/0da8afb52a71d0a4f2bd3152357b1a441e393b286374802b9d3addab4ab5/trove_classifiers-2026.9.21.13-py3-none-any.whl", using: :nounzip
      sha256 "8b1ff4f9c191b1040b71c37f1e445ab99732911e3cd91de52838453a854d7a17"
    end
    resource "truststore" do
      url "https://files.pythonhosted.org/packages/51/e9/3a7820be2bb0fe53b6bc9c3be26d3d1158004e4c3ab953aa6840b955b1e9/truststore-0.10.5-py3-none-any.whl", using: :nounzip
      sha256 "9aaaedaefaf06d8b206278cf8b5012bc897f485a874503501e12d776df78951c"
    end
    resource "typing-extensions" do
      url "https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8"
    end
    resource "typing-inspection" do
      url "https://files.pythonhosted.org/packages/de/0c/ea2544850a7c135e15033a5c7a8e7211136184b7ae63e2239d557c2b3019/typing_inspection-0.4.5-py3-none-any.whl", using: :nounzip
      sha256 "bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39"
    end
    resource "tzdata" do
      url "https://files.pythonhosted.org/packages/0a/66/9a06c2227fedfd4919f0eaaa8b94377d9730882a7e4f95823c9a331ab5e1/tzdata-2026.6-py2.py3-none-any.whl", using: :nounzip
      sha256 "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec"
    end
    resource "urllib3" do
      url "https://files.pythonhosted.org/packages/2a/6c/4df62db7d535c9b55abf7dfc92f86f15234eb82f7f45ce9ffc2be9f70743/urllib3-2.8.1-py3-none-any.whl", using: :nounzip
      sha256 "12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435"
    end
    resource "uvicorn" do
      url "https://files.pythonhosted.org/packages/0c/91/6f86d2781c752382f77f9b7f1dbbbaafd5172e9cc7b36a9804f99a0d9007/uvicorn-0.58.0-py3-none-any.whl", using: :nounzip
      sha256 "438461e63406d4d7688c70cfe5b83ac9bbb3dae0554e653fe4d154c64665603e"
    end
    resource "uvloop" do
      url "https://files.pythonhosted.org/packages/c4/e3/8caf4188d7daa887f9727dfb5f7c2035d096cc5e92411c4d77e852e71bfa/uvloop-0.24.0-cp312-cp312-macosx_10_13_universal2.whl", using: :nounzip
      sha256 "06e00a1e65db34189c5ad61e6242a8a4584b0c3c40f1af10896559cedc6b6fa6"
    end
    resource "vcs-versioning" do
      url "https://files.pythonhosted.org/packages/73/1d/ad4064bf12f4503bf61e65d74c93c523672776d25ee0a06aaf42ae09ef3f/vcs_versioning-2.6.0-py3-none-any.whl", using: :nounzip
      sha256 "f8bebd1302ebc12e67ceb30fc7dd698ec969414b6fa43b30c3f14ac9b1e72c41"
    end
    resource "watchfiles" do
      url "https://files.pythonhosted.org/packages/c7/8a/894799b485fe9473ad10422a0d9668e53fb78e3a2b5cc6061159572844ad/watchfiles-1.3.0-cp310-abi3-macosx_11_0_arm64.whl", using: :nounzip
      sha256 "bbc1198edfdc90fda0600f825aa94150f428dfcbf8138746f55998e0e660d64c"
    end
    resource "websockets" do
      url "https://files.pythonhosted.org/packages/eb/27/9db924cb0dbf22eade78d98fbae77790f9bf6bc729e6ab29aef9d68e4156/websockets-17.4-py3-none-any.whl", using: :nounzip
      sha256 "c6bd2c9781915592b209160d0f017d4c7c82ad53075e6b0c24d2a89299e7f9e9"
    end
    resource "yara-x" do
      url "https://files.pythonhosted.org/packages/88/c7/5e80155b8c86a0ee1e3a73bb17349867508754f9c399f9042480d4864630/yara_x-1.25.0-cp39-abi3-macosx_14_0_arm64.whl", using: :nounzip
      sha256 "84f1b547f1a97703ac766af3679ced51fca13cd7dfaf376f171de9f589cfb7be"
    end
    resource "yarl" do
      url "https://files.pythonhosted.org/packages/54/22/318c7980066769c6bcd9221ed2248294f5698811da099013098c670565ed/yarl-1.25.1-py3-none-any.whl", using: :nounzip
      sha256 "681c758b0490f9e96b78e5fa8e8dc6e648e9185bb6eaebe73183c33ea0c445f3"
    end
    resource "zipp" do
      url "https://files.pythonhosted.org/packages/b8/44/7bd2007260da11cccca29ba2d4c345f1287aa663db38ee7cefeabf6386a5/zipp-4.1.2-py3-none-any.whl", using: :nounzip
      sha256 "b30cb6cd253122169c47de245ca24a86bac2a5d3802ba15bf7ba6414eb9e144d"
    end
  end
  on_intel do
    resource "cel-helper" do
      url "https://files.pythonhosted.org/packages/bb/30/ebc884a0d2eae980747bd68f08114f07c5ac35c77e038d331709b8870bac/cisco_ai_skill_scanner-2.3.4-cp311.cp312.cp313.cp314-none-macosx_13_0_x86_64.whl"
      sha256 "12ee84dabb74e232a2d61b9cffd61eaf6badc4f8e01c219087dcd3b1730bdf42"
    end
    resource "aiohappyeyeballs" do
      url "https://files.pythonhosted.org/packages/71/43/1947f06babed6b3f1d7f38b0c767f52df66bfb2bc10b468c4a7de9eceff2/aiohappyeyeballs-2.7.1-py3-none-any.whl", using: :nounzip
      sha256 "9243213661e29250eb41368e5daa826fc017156c3b8a11440826b2e3ed376472"
    end
    resource "aiohttp" do
      url "https://files.pythonhosted.org/packages/68/30/173960c42b05a6c59f7558e4b12a4b0d9ba376cf6aa9bde7f9e08a30ca8d/aiohttp-3.14.5-py3-none-any.whl", using: :nounzip
      sha256 "efc21a454892828368b11c2c780de0ff8bc991f73f6b99c6b66e56205470929b"
    end
    resource "aiosignal" do
      url "https://files.pythonhosted.org/packages/fb/76/641ae371508676492379f16e2fa48f4e2c11741bd63c48be4b12a6b09cba/aiosignal-1.4.0-py3-none-any.whl", using: :nounzip
      sha256 "053243f8b92b990551949e63930a839ff0cf0b0ebbe0597b0f3fb19e1a0fe82e"
    end
    resource "annotated-doc" do
      url "https://files.pythonhosted.org/packages/5e/b1/9530d6bee606979d54501adcc767d958a38929827f11a524b0d93429d2ad/annotated_doc-0.0.7-py3-none-any.whl", using: :nounzip
      sha256 "6bc31bbbec6dfaaedc1676dbc11dbda96fe22a2b5c400e9ebad113fec44a9dc6"
    end
    resource "annotated-types" do
      url "https://files.pythonhosted.org/packages/99/91/8acff4f5e50511b911bbccb72b8628a49c68ce14148cd9f6431094859a90/annotated_types-0.8.0-py3-none-any.whl", using: :nounzip
      sha256 "f072f4d804ea359e4eaf198b1af7a8b0943881a87f31bb764f8bf219bb9419e0"
    end
    resource "anthropic" do
      url "https://files.pythonhosted.org/packages/2f/1a/b1bd30cda3790557e8791bec5922a6ec8fabb6fa8b008c76a39cf7be6152/anthropic-0.125.0-py3-none-any.whl", using: :nounzip
      sha256 "3486013602eca76d8b12540764e53654f02cf4951110bca86cf06e67428a9f21"
    end
    resource "anyio" do
      url "https://files.pythonhosted.org/packages/a9/16/7757fb84c819accc7d7e9af5291b261e4abb8627ee040f99e7d35ef2457a/anyio-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "c66ae634e0b8228396b801741beb3294326d4b6102f7bba4041c0dfb58c29026"
    end
    resource "attrs" do
      url "https://files.pythonhosted.org/packages/64/b4/17d4b0b2a2dc85a6df63d1157e028ed19f90d4cd97c36717afef2bc2f395/attrs-26.1.0-py3-none-any.whl", using: :nounzip
      sha256 "c647aa4a12dfbad9333ca4e71fe62ddc36f4e63b2d260a37a8b83d2f043ac309"
    end
    resource "boto3" do
      url "https://files.pythonhosted.org/packages/31/78/143cd0a9182a967fd55ba17441d4d34c681b4060bdab40c5f8d7f7053443/boto3-1.45.5-py3-none-any.whl", using: :nounzip
      sha256 "2c409a88c1da3402fbd6d0db87dc4bd77d0815b4ae95f9dc8a79cd7164900b82"
    end
    resource "botocore" do
      url "https://files.pythonhosted.org/packages/0b/39/c2b410dfe5b0dec393efd422091fa9c92000ac1b75a4e9489c44e1e8c011/botocore-1.45.5-py3-none-any.whl", using: :nounzip
      sha256 "61c8dfd2c779b772305c3abb41f070424215eec602fb6ef2449ae5843982c3e4"
    end
    resource "cachetools" do
      url "https://files.pythonhosted.org/packages/36/4b/7d68cdacd9a19501d2adf5d3a1f67e8cc841b807492a85dc56fd3a75d104/cachetools-7.3.6-py3-none-any.whl", using: :nounzip
      sha256 "93d62f8014df81de88139ebf3dff42534e0d448f69369d1817d9f4eca11f0162"
    end
    resource "certifi" do
      url "https://files.pythonhosted.org/packages/6d/39/5eec3296860b94ac20bb8ed807725b88f6adfab3f343df592afd975f5f86/certifi-2026.11.20-py3-none-any.whl", using: :nounzip
      sha256 "7422df25243767b9877031a2248cb14d09ddac9beee846f4cef3d5c9191d488f"
    end
    resource "cffi" do
      url "https://files.pythonhosted.org/packages/10/69/43965eccfdead3b9220015fd1320e117be8c6ed01a62ffab76eeb752f5d5/cffi-2.1.1-cp312-cp312-macosx_10_15_x86_64.whl", using: :nounzip
      sha256 "c8c69575568085ba0b1b10c0249d779a214aea6f6522e949a0fc9fb0fcb449d0"
    end
    resource "charset-normalizer" do
      url "https://files.pythonhosted.org/packages/d2/0d/07ab8eb9b7015274353eac2add4067bde1ab1b51912bbae505392905eedd/charset_normalizer-3.5.3-py3-none-any.whl", using: :nounzip
      sha256 "96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132"
    end
    resource "click" do
      url "https://files.pythonhosted.org/packages/31/7d/164b7ffc8624fe9efb4221bf9af485d5c1e41b9ae118045d2b6dc5457d8b/click-8.5.1-py3-none-any.whl", using: :nounzip
      sha256 "8bb5376d2006950386f8c6427613334a2acadc5f559cb80e638d00b4df957e37"
    end
    resource "colorclass" do
      url "https://files.pythonhosted.org/packages/30/b6/daf3e2976932da4ed3579cff7a30a53d22ea9323ee4f0d8e43be60454897/colorclass-2.2.2-py2.py3-none-any.whl", using: :nounzip
      sha256 "6f10c273a0ef7a1150b1120b6095cbdd68e5cf36dfd5d0fc957a2500bbf99a55"
    end
    resource "coloredlogs" do
      url "https://files.pythonhosted.org/packages/a7/06/3d6badcf13db419e25b07041d9c7b4a2c331d3f4e7134445ec5df57714cd/coloredlogs-15.0.1-py2.py3-none-any.whl", using: :nounzip
      sha256 "612ee75c546f53e92e70049c9dbfcc18c935a2b9a53b66085ce9ef6a6e5c0934"
    end
    resource "confusable-homoglyphs" do
      url "https://files.pythonhosted.org/packages/c5/6e/c0fcbb7d341a46cf4241a6aa9e6a737734f0657521fc1bcd074953fe4eea/confusable_homoglyphs-3.3.1-py2.py3-none-any.whl", using: :nounzip
      sha256 "84c92cb79dc7f55aa290d0762b2349abd8dee4c16fbe6f99eac978d394e2e6a1"
    end
    resource "cryptography" do
      url "https://files.pythonhosted.org/packages/1b/bc/ee4137cbbe105652c0ee4252792b78fc8e7afa4b8e61d9d5dc05a7f45731/cryptography-48.0.1-cp311-abi3-macosx_10_9_universal2.whl", using: :nounzip
      sha256 "3e4a1a3232eef2e6c732827d5722db29a0cc8b27af2a4d865b094cf954be9ca1"
    end
    resource "distro" do
      url "https://files.pythonhosted.org/packages/12/b3/231ffd4ab1fc9d679809f356cebee130ac7daa00d6d6f3206dd4fd137e9e/distro-1.9.0-py3-none-any.whl", using: :nounzip
      sha256 "7bffd925d65168f85027d8da9af6bddab658135b840670a223589bc0c8ef02b2"
    end
    resource "docstring-parser" do
      url "https://files.pythonhosted.org/packages/a7/5f/ed01f9a3cdffbd5a008556fc7b2a08ddb1cc6ace7effa7340604b1d16699/docstring_parser-0.18.0-py3-none-any.whl", using: :nounzip
      sha256 "b3fcbed555c47d8479be0796ef7e19c2670d428d72e96da63f3a40122860374b"
    end
    resource "easygui" do
      url "https://files.pythonhosted.org/packages/8e/a7/b276ff776533b423710a285c8168b52551cb2ab0855443131fdc7fd8c16f/easygui-0.98.3-py2.py3-none-any.whl", using: :nounzip
      sha256 "33498710c68b5376b459cd3fc48d1d1f33822139eb3ed01defbc0528326da3ba"
    end
    resource "fastapi" do
      url "https://files.pythonhosted.org/packages/5e/96/f77bb3a0a3fdaa6877bbe4cebf2b9792e495a267c3ded1483fe73f296b58/fastapi-0.168.3-py3-none-any.whl", using: :nounzip
      sha256 "8e53f25ff06f116f30b2478938bce798b8456b2c0ae0d3ef91939ae423226fcb"
    end
    resource "fastuuid" do
      url "https://files.pythonhosted.org/packages/02/a2/e78fcc5df65467f0d207661b7ef86c5b7ac62eea337c0c0fcedbeee6fb13/fastuuid-0.14.0-cp312-cp312-macosx_10_12_x86_64.macosx_11_0_arm64.macosx_10_12_universal2.whl", using: :nounzip
      sha256 "77e94728324b63660ebf8adb27055e92d2e4611645bf12ed9d88d30486471d0a"
    end
    resource "filelock" do
      url "https://files.pythonhosted.org/packages/98/67/9a25620cfe8714d1cbc824dfa137726f51c3f96907d03481d59dc4b9a826/filelock-4.7.0-py3-none-any.whl", using: :nounzip
      sha256 "4683ff145006a0a568ae9ebcacedab5b7c36974ff1852beb8d24eb543b68769b"
    end
    resource "flatbuffers" do
      url "https://files.pythonhosted.org/packages/e6/7f/bcc7654037a71c703a330be75a85a76b0b548c8d0edbfe092a662d268724/flatbuffers-26.12.11-py3-none-any.whl", using: :nounzip
      sha256 "d66fbef33012bcb895eed8254f91ced8c3d5ef4ed6019ae3fe96195edd53e6b3"
    end
    resource "frozenlist" do
      url "https://files.pythonhosted.org/packages/9a/9a/e35b4a917281c0b8419d4207f4334c8e8c5dbf4f3f5f9ada73958d937dcc/frozenlist-1.8.0-py3-none-any.whl", using: :nounzip
      sha256 "0c18a16eab41e82c295618a77502e17b195883241c563b00f0aa5106fc4eaa0d"
    end
    resource "fsspec" do
      url "https://files.pythonhosted.org/packages/6c/c0/a98505f18594f1bce828bb159cec0fcf9860562f1a2c85913409fc8f3d9e/fsspec-2026.9.0-py3-none-any.whl", using: :nounzip
      sha256 "8dd6e646e99ea382bd85f97a45e6b526a442d79423a7dc673f1e2756d05fcb5f"
    end
    resource "h11" do
      url "https://files.pythonhosted.org/packages/04/4b/29cac41a4d98d144bf5f6d33995617b185d14b22401f75ca86f384e87ff1/h11-0.16.0-py3-none-any.whl", using: :nounzip
      sha256 "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86"
    end
    resource "h2" do
      url "https://files.pythonhosted.org/packages/7e/22/e85faf23bd72a92d1921e37d674ca56eb298a3c8be31fdecef0ff2b3aaac/h2-4.4.1-py3-none-any.whl", using: :nounzip
      sha256 "0e25f1462b23c9cb82d9eb02e28bc706dac2a68cb457c6a0d74d63c8a2a5d0e6"
    end
    resource "hatch-vcs" do
      url "https://files.pythonhosted.org/packages/5f/48/1f85cee4b7b4f40b9b814b1febbc661bda6ced9649e410a0b74f6e415dd0/hatch_vcs-0.5.0-py3-none-any.whl", using: :nounzip
      sha256 "b49677dbdc597460cc22d01b27ab3696f5e16a21ecf2700fb01bc28e1f2a04a7"
    end
    resource "hatchling" do
      url "https://files.pythonhosted.org/packages/32/64/4afe5dd77b2939a93e8c9513f8082dbd049ecba9c1484a379a0f6ae29d6b/hatchling-1.33.0-py3-none-any.whl", using: :nounzip
      sha256 "415290b84f464d2884303fca8974d38e7b85579069fab02a15db0828fbb1446d"
    end
    resource "hf-xet" do
      url "https://files.pythonhosted.org/packages/0b/0c/15a7d57b27fb6167acd9af14808384b613882dc3e9ee7dd5ff3682648970/hf_xet-1.8.2-cp38-abi3-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "76fc28c461ccefc2cdb6903d708699fd04ab77476820acf4100f7f9665a73501"
    end
    resource "hpack" do
      url "https://files.pythonhosted.org/packages/71/b4/4a9fcfb2aef6ba44d9073ecd301443aa00b3dac95de5619f2a7de7ec8a91/hpack-4.2.0-py3-none-any.whl", using: :nounzip
      sha256 "858ac0b02280fa582b5080d68db0899c62a80375e0e5413a74970c5e518b6986"
    end
    resource "httpcore" do
      url "https://files.pythonhosted.org/packages/7e/f5/f66802a942d491edb555dd61e3a9961140fd64c90bce1eafd741609d334d/httpcore-1.0.9-py3-none-any.whl", using: :nounzip
      sha256 "2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55"
    end
    resource "httpcore2" do
      url "https://files.pythonhosted.org/packages/3a/99/f09b0debe5548a1c72bda118309d664b281d463670d7afc54094e21784ab/httpcore2-2.18.1-py3-none-any.whl", using: :nounzip
      sha256 "7efa2a2bb6ee1c499859276252e65083b7ac434f9781a96c9a6d7178b9eec252"
    end
    resource "httptools" do
      url "https://files.pythonhosted.org/packages/c2/0b/9b6de4a01a563a904d0826c9069c824b330e1816df26c9bdf93f60b50857/httptools-0.9.0-cp312-cp312-macosx_11_0_x86_64.whl", using: :nounzip
      sha256 "45b3002392948dcf578029c89f6318e1289a993a1a5ec38a4161560fab60f811"
    end
    resource "httpx" do
      url "https://files.pythonhosted.org/packages/82/c6/dddba524648da23345e446e6413530474e19e44122dba752d34ae7c4ae57/httpx-0.29.0-py3-none-any.whl", using: :nounzip
      sha256 "6734dcf742ced6e8018e45d3f9f7728975b6b3e1085a24f3e2c056069d858bd1"
    end
    resource "httpx2" do
      url "https://files.pythonhosted.org/packages/ec/bc/be583006efe6a5bd50d64d3bbbea90d2bd42a5541868eda4d13359e17d18/httpx2-2.18.1-py3-none-any.whl", using: :nounzip
      sha256 "72412b3d2491b60287ed0d261b197e3b1b884212a2054925cc486a8f3d878372"
    end
    resource "huggingface-hub" do
      url "https://files.pythonhosted.org/packages/3f/46/7eaf352186f0255785a32016ea418f1f8a835b660a91c2cf14af70474ed5/huggingface_hub-2.8.0-py3-none-any.whl", using: :nounzip
      sha256 "e70940e7dda7b2c49d5bfe521d380501322ba9b96c33745318ffd902793c5ad6"
    end
    resource "humanfriendly" do
      url "https://files.pythonhosted.org/packages/23/2a/7db7d97bcb0e3ba7846805b745aa1eb3acbce80f0028c9828056e09b6273/humanfriendly-10.1-py2.py3-none-any.whl", using: :nounzip
      sha256 "4b81ab6caae69668d04ba85f5446bf193a96e98ecc585ed211043892e912ac87"
    end
    resource "hyperframe" do
      url "https://files.pythonhosted.org/packages/3c/9b/fdd8ecd75ecb096ca69ee56962c0cf6a91cf4e6f20a1c3a9c6e524bc54b0/hyperframe-6.2.0-py3-none-any.whl", using: :nounzip
      sha256 "85989d88c5a03aefbd2188baabf662dd7940f8039d4d8196ebd69b36958f9046"
    end
    resource "idna" do
      url "https://files.pythonhosted.org/packages/30/a7/caf58945e4b58d65a2e1600a58874c054186ed409c4ea39de423a0862dcb/idna-3.22-py3-none-any.whl", using: :nounzip
      sha256 "31a31af1332d71003834bba75d6ace36b5c68932a27e803d745d3fb0e78988e4"
    end
    resource "importlib-metadata" do
      url "https://files.pythonhosted.org/packages/7d/f9/97f2ca8bb3ec6e4b1d64f983ebe98b9a192faddff67fac3d6303a537e670/importlib_metadata-8.9.0-py3-none-any.whl", using: :nounzip
      sha256 "e0f761b6ea91ced3b0844c14c9d955224d538105921f8e6754c00f6ca79fba7f"
    end
    resource "Jinja2" do
      url "https://files.pythonhosted.org/packages/62/a1/3d680cbfd5f4b8f15abc1d571870c5fc3e594bb582bc3b64ea099db13e56/jinja2-3.1.6-py3-none-any.whl", using: :nounzip
      sha256 "85ece4451f492d0c13c5dd7c13a64681a86afae63a5f347908daf103ce6d2f67"
    end
    resource "jiter" do
      url "https://files.pythonhosted.org/packages/01/fd/30cb61b5879805df31183dddc1065665fd9ebffc5bb0e1db10491214b8fe/jiter-0.21.0-cp312-cp312-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "fab2216d63dc6f13ba92360bae73cbcdc4d2fc2a4cdd54cf966d1776950c3b91"
    end
    resource "jmespath" do
      url "https://files.pythonhosted.org/packages/14/2f/967ba146e6d58cf6a652da73885f52fc68001525b4197effc174321d70b4/jmespath-1.1.0-py3-none-any.whl", using: :nounzip
      sha256 "a5663118de4908c91729bea0acadca56526eb2698e83de10cd116ae0f4e97c64"
    end
    resource "jsonschema" do
      url "https://files.pythonhosted.org/packages/69/90/f63fb5873511e014207a475e2bb4e8b2e570d655b00ac19a9a0ca0a385ee/jsonschema-4.26.0-py3-none-any.whl", using: :nounzip
      sha256 "d489f15263b8d200f8387e64b4c3a75f06629559fb73deb8fdfb525f2dab50ce"
    end
    resource "jsonschema-specifications" do
      url "https://files.pythonhosted.org/packages/41/45/1a4ed80516f02155c51f51e8cedb3c1902296743db0bbc66608a0db2814f/jsonschema_specifications-2025.9.1-py3-none-any.whl", using: :nounzip
      sha256 "98802fee3a11ee76ecaca44429fda8a41bff98b00a0f2838151b113f210cc6fe"
    end
    resource "linkify-it-py" do
      url "https://files.pythonhosted.org/packages/fe/e2/e26daa8172ea1ca04bb6e1f54985f3089b5b1a565de84a0a1b7e28a91c3d/linkify_it_py-2.2.3-py3-none-any.whl", using: :nounzip
      sha256 "6f559c39c0a40dcb935f3b1e98c7ee6c82d9f1fe6da4d17bdc7be6276b1a647f"
    end
    resource "litellm" do
      url "https://files.pythonhosted.org/packages/31/17/667b43fba68363f1e6b0d1c6567ca0aaf7c02abd07ec167c8cb9e3eaee82/litellm-1.114.2-cp310-abi3-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "f40d04b26ce2258bfd44b9cfe68dba25814b93360c15d549179e3ebd19891daa"
    end
    resource "magika" do
      url "https://files.pythonhosted.org/packages/93/eb/24d94db0530029649b266ec3ca8221c07f2754f56046181f13237d2518f5/magika-1.0.3-py3-none-any.whl", using: :nounzip
      sha256 "938d8e033953f2ddeb8c35dc423aa289ca116bfa7a71a778f6e77460f9025803"
    end
    resource "markdown-it-py" do
      url "https://files.pythonhosted.org/packages/18/9e/fe8e0e95757f448e97099819bdfcd0efeea28b85abb4944c13fa9165fe16/markdown_it_py-4.4.0-py3-none-any.whl", using: :nounzip
      sha256 "54aabf22be5c222fb6267aa11bed4c616658c7cee1ba0dc9bd87a1e3258395ad"
    end
    resource "MarkupSafe" do
      url "https://files.pythonhosted.org/packages/81/09/4c59d56b8461ae8eb0d8ba34bb25b7e618547044679d58a82ef9b2479fc1/markupsafe-3.0.4-cp312-cp312-macosx_10_13_x86_64.whl", using: :nounzip
      sha256 "61631e08084be9e21a8967ec3139c7616ed7c5e9368e05c86d1b39562c8a57b6"
    end
    resource "mdit-py-plugins" do
      url "https://files.pythonhosted.org/packages/14/48/4e237c2bdf843b527a6f5ef23681974335ff92653b5729290d9d44539916/mdit_py_plugins-0.8.0-py3-none-any.whl", using: :nounzip
      sha256 "f8a0ef23a46fd7f647512f9df77b66aefeabd9909ac0fa384ccfa5619c06f31d"
    end
    resource "mdurl" do
      url "https://files.pythonhosted.org/packages/b3/38/89ba8ad64ae25be8de66a6d463314cf1eb366222074cfda9ee839c56a4b4/mdurl-0.1.2-py3-none-any.whl", using: :nounzip
      sha256 "84008a41e51615a49fc9966191ff91509e3c40b939176e643fd50a5c2196b8f8"
    end
    resource "mpmath" do
      url "https://files.pythonhosted.org/packages/43/e3/7d92a15f894aa0c9c4b49b8ee9ac9850d6e63b03c9c32c0367a13ae62209/mpmath-1.3.0-py3-none-any.whl", using: :nounzip
      sha256 "a0b2b9fe80bbcd81a6647ff13108738cfb482d481d826cc0e02f5b35e5c88d2c"
    end
    resource "msoffcrypto-tool" do
      url "https://files.pythonhosted.org/packages/2e/6b/2565bec54ff58538587358adf379d40ce323a4a63b6b07f43fc6e30349ce/msoffcrypto_tool-6.1.2-py3-none-any.whl", using: :nounzip
      sha256 "8fdacbde6c57ba0b3b04eee8c18846da13c939bbdc74510d9feb6aade4b46584"
    end
    resource "multidict" do
      url "https://files.pythonhosted.org/packages/ec/38/b3f8b95b76e9d02532d6fffce4ff475ab2e0968b9d25fbcb1041424f5fac/multidict-7.3.0-py3-none-any.whl", using: :nounzip
      sha256 "d1d864bdcc5bc0e1cbd1d0c2a4ade7ce7e5474955440a60fb1fd6d0196657fdb"
    end
    resource "numpy" do
      url "https://files.pythonhosted.org/packages/20/74/5b99f425938870958d43dc9f7b17c684e793ce47ec46b7885cdc7acea285/numpy-2.5.5-cp312-cp312-macosx_10_13_x86_64.whl", using: :nounzip
      sha256 "7da9a248f149cfbb220c6da964a59c8d051d516704f7758acfb81eb382a05d97"
    end
    resource "olefile" do
      url "https://files.pythonhosted.org/packages/17/d3/b64c356a907242d719fc668b71befd73324e47ab46c8ebbbede252c154b2/olefile-0.47-py2.py3-none-any.whl", using: :nounzip
      sha256 "543c7da2a7adadf21214938bb79c83ea12b473a4b6ee4ad4bf854e7715e13d1f"
    end
    resource "oletools" do
      url "https://files.pythonhosted.org/packages/ac/ff/05257b7183279b80ecec6333744de23f48f0faeeba46c93e6d13ce835515/oletools-0.60.2-py2.py3-none-any.whl", using: :nounzip
      sha256 "72ad8bd748fd0c4e7b5b4733af770d11543ebb2bf2697455f99f975fcd50cc96"
    end
    resource "onnxruntime" do
      url "https://files.pythonhosted.org/packages/91/9d/a81aafd899b900101988ead7fb14974c8a58695338ab6a0f3d6b0100f30b/onnxruntime-1.23.2-cp312-cp312-macosx_13_0_x86_64.whl", using: :nounzip
      sha256 "218295a8acae83905f6f1aed8cacb8e3eb3bd7513a13fe4ba3b2664a19fc4a6b"
    end
    resource "openai" do
      url "https://files.pythonhosted.org/packages/64/a8/bb76c7356de8ad57f59d5ff993d434df0607f07f08bcc9c9a5c275e399c0/openai-2.54.0-py3-none-any.whl", using: :nounzip
      sha256 "89089789197ccdb87f173a03145ed1598d00795220c93e96cf712b1cbf5e5f2b"
    end
    resource "opentelemetry-api" do
      url "https://files.pythonhosted.org/packages/df/7a/5fb1f2575720f2eede57a24fa0b30a44b12e38d3ca1ca1268a4df2b6475b/opentelemetry_api-1.46.2-py3-none-any.whl", using: :nounzip
      sha256 "fabde235081afc2c5a5203d5df75e15297720295c423a6258ac729b60d6ac15e"
    end
    resource "packaging" do
      url "https://files.pythonhosted.org/packages/ba/7b/5504f91c9c2733f693d7759e50ede5d27119d4da7e5836c46d3b5ff81d56/packaging-26.4-py3-none-any.whl", using: :nounzip
      sha256 "81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2"
    end
    resource "pathspec" do
      url "https://files.pythonhosted.org/packages/f1/d9/7fb5aa316bc299258e68c73ba3bddbc499654a07f151cba08f6153988714/pathspec-1.1.1-py3-none-any.whl", using: :nounzip
      sha256 "a00ce642f577bf7f473932318056212bc4f8bfdf53128c78bbd5af0b9b20b189"
    end
    resource "pcodedmp" do
      url "https://files.pythonhosted.org/packages/ba/72/b380fb5c89d89c3afafac8cf02a71a45f4f4a4f35531ca949a34683962d1/pcodedmp-1.2.6-py2.py3-none-any.whl", using: :nounzip
      sha256 "4441f7c0ab4cbda27bd4668db3b14f36261d86e5059ce06c0828602cbe1c4278"
    end
    resource "pdfid" do
      url "https://files.pythonhosted.org/packages/29/48/9ba402d773ffac76515720f98f3a01a2802737b6a2b75cac1fb8ba269a7a/pdfid-1.1.3-py3-none-any.whl", using: :nounzip
      sha256 "9b9b72145a81759c6e9f327eb0e115a30a3fbd140fa5bd5da0d1956ec4c9f65a"
    end
    resource "platformdirs" do
      url "https://files.pythonhosted.org/packages/f3/6a/0fa5bfa0587d7d9285b6d07bfbd1b27bd73cfd934119bd58998e77550c4d/platformdirs-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "b1e850499b77dd0c1d949a34c72f54efa964c59e66eb94bcc9ea05ceeb33dc18"
    end
    resource "pluggy" do
      url "https://files.pythonhosted.org/packages/40/9e/2b38731e0fc536806f16490e1a12d7f0dc2a1235aa8cc07bcc75416a7daa/pluggy-1.7.0-py3-none-any.whl", using: :nounzip
      sha256 "7dd7b0d8832ba3cb632c306926ded123429211b83641b35dc5c41ad2d34f9bec"
    end
    resource "propcache" do
      url "https://files.pythonhosted.org/packages/f5/cd/785c64ed382f3f04201870267b02783f63b4678c2acfddc177a3ebcc2727/propcache-0.5.4-py3-none-any.whl", using: :nounzip
      sha256 "62c60aec739ed00124573cce1178138fd690c7676352d67a37328c1cf51d7468"
    end
    resource "protobuf" do
      url "https://files.pythonhosted.org/packages/c4/72/02445137af02769918a93807b2b7890047c32bfb9f90371cbc12688819eb/protobuf-6.33.6-py3-none-any.whl", using: :nounzip
      sha256 "77179e006c476e69bf8e8ce866640091ec42e1beb80b213c3900006ecfba6901"
    end
    resource "pycparser" do
      url "https://files.pythonhosted.org/packages/b6/ae/315bbeee126a769cbde43cf4908acb4b40408d8bf8bbf334dd7368d8dadf/pycparser-3.12-py3-none-any.whl", using: :nounzip
      sha256 "a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e"
    end
    resource "pydantic" do
      url "https://files.pythonhosted.org/packages/8a/8c/824a686c4ba815ddb0722f9e66272088bccd4e1ae1d2f7015375e4a4fc7f/pydantic-2.14.4-py3-none-any.whl", using: :nounzip
      sha256 "653a2ad9f6d8858529c77c72717d0ea991d6c6837fe683246b2f4b2bbfc3fadc"
    end
    resource "pydantic_core" do
      url "https://files.pythonhosted.org/packages/2e/ce/c79f87db419571137da902afa5cb16f7a981943bb9e0a520886fc4ed06e6/pydantic_core-2.50.5-cp312-cp312-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "24d23de96195ff9637e5940a7fbde3bea6a355b26fb5f491737dd803aa5d5a93"
    end
    resource "pydantic-settings" do
      url "https://files.pythonhosted.org/packages/d3/35/b4540541f66c9bd9508e44e1147af2032a43bed1f279a696c22dfa4e0e4e/pydantic_settings-2.16.4-py3-none-any.whl", using: :nounzip
      sha256 "4847e7bee4579e8cc3c74beb22e462807270811e6aaadb4d07271a481e9daa75"
    end
    resource "Pygments" do
      url "https://files.pythonhosted.org/packages/71/46/17f022dd3e953bf20a04a028a21ec746d942f8d2af30fa0f124fa0e6a684/pygments-2.21.0-py3-none-any.whl", using: :nounzip
      sha256 "2363c69b61c4a97c838da3b130dcd6468f4848992b21a82f2a63ec34377137d9"
    end
    resource "PyJWT" do
      url "https://files.pythonhosted.org/packages/50/ca/44de4e75f8aadc457f0634be3b542815078ded46dca30efb960edeecad6e/pyjwt-2.15.1-py3-none-any.whl", using: :nounzip
      sha256 "42d59d631f7768a1028a64c7ff581a9bf7519804daf91fc5b6c56e30eec5e193"
    end
    resource "pyparsing" do
      url "https://files.pythonhosted.org/packages/ec/8b/ce4d6756098c77d74e9a6d7c9c3f705d72c66f9e05f4af7a0305c6a2dbb3/pyparsing-3.3.4-py3-none-any.whl", using: :nounzip
      sha256 "908d480b884e4c8418067f47abf4c4a90ac920b2b4e9436d6ca18080337b2dac"
    end
    resource "python-dateutil" do
      url "https://files.pythonhosted.org/packages/2f/a9/52b89563d154433d79b51ed1eb4842bf7334cb2696891a7fe135618853d7/python_dateutil-4.0.0-py3-none-any.whl", using: :nounzip
      sha256 "a5e246f79eb80475e691bf93862cead98decd8a498cf53ba0516fcdc0f50dc1c"
    end
    resource "python-dotenv" do
      url "https://files.pythonhosted.org/packages/60/d1/38f3a3405989a89ac18390803e70c6ad7c7760da4f9b83cbeca0c44a0c72/python_dotenv-1.2.4-py3-none-any.whl", using: :nounzip
      sha256 "42269a8a5b3fd54ffa6f3d84b18abed50064717576b4ecf03dc4a55d8aa04fdc"
    end
    resource "python-frontmatter" do
      url "https://files.pythonhosted.org/packages/a6/a3/17c284b4f4d8ad50f0f9ba70ad8fcc35c777aeafcdbbffdd91bbdc5ab379/python_frontmatter-1.3.0-py3-none-any.whl", using: :nounzip
      sha256 "9f7dd9260bec99044219159a329f64f039087f9d1a2124c9442556f2fe6f82ec"
    end
    resource "python-multipart" do
      url "https://files.pythonhosted.org/packages/ba/0c/7cac656d268ae5b1c7626759d5481e1235656c6dfd21db32d0c8cdd9f066/python_multipart-0.0.37-py3-none-any.whl", using: :nounzip
      sha256 "d5b93904aa435d764f9fe8136daf870671aeaba51655be8c1112131bfe8369cd"
    end
    resource "PyYAML" do
      url "https://files.pythonhosted.org/packages/ce/95/99ed2e118f4082357a8d1fba4f305a03f39311a7983241a318aa6043f7dc/pyyaml-6.0.5-cp312-cp312-macosx_10_15_x86_64.whl", using: :nounzip
      sha256 "0fffddba0026fe4ef2b98b7a6f0066e70b83dff1cf0fb51749d779c139cf6872"
    end
    resource "referencing" do
      url "https://files.pythonhosted.org/packages/2c/58/ca301544e1fa93ed4f80d724bf5b194f6e4b945841c5bfd555878eea9fcb/referencing-0.37.0-py3-none-any.whl", using: :nounzip
      sha256 "381329a9f99628c9069361716891d34ad94af76e461dcb0335825aecc7692231"
    end
    resource "regex" do
      url "https://files.pythonhosted.org/packages/a4/53/31e1ca8f069f2d358fb7dced915a48252bbfc35caeca7bff697f16f226e6/regex-2026.12.19-cp312-cp312-macosx_10_13_x86_64.whl", using: :nounzip
      sha256 "fcf58c8eaaa38451e9152c1d1a5a627393b58ac863bffcda207fb07474af4dea"
    end
    resource "requests" do
      url "https://files.pythonhosted.org/packages/a0/f4/c67b0b3f1b9245e8d266f0f112c500d50e5b4e83cb6f3b71b6528104182a/requests-2.34.2-py3-none-any.whl", using: :nounzip
      sha256 "2a0d60c172f83ac6ab31e4554906c0f3b3588d37b5cb939b1c061f4907e278e0"
    end
    resource "rich" do
      url "https://files.pythonhosted.org/packages/b3/76/6d163cfac87b632216f71879e6b2cf17163f773ff59c00b5ff4900a80fa3/rich-14.3.4-py3-none-any.whl", using: :nounzip
      sha256 "07e7adb4690f68864777b1450859253bed81a99a31ac321ac1817b2313558952"
    end
    resource "rpds-py" do
      url "https://files.pythonhosted.org/packages/5d/34/a828586ea3329fbb50895b50e9cf98ca3d924a9f41a0b26d443bff1b3794/rpds_py-2026.9.1-cp312-cp312-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "50906f5aea24b5a865cbd0a589698288631d9f3a54c3a937c83aefa95a0d14af"
    end
    resource "s3transfer" do
      url "https://files.pythonhosted.org/packages/8a/ed/8594f59638e7c96391c6faa86ed7ff69c08ee18cc384af3cfcb374b711ab/s3transfer-0.19.4-py3-none-any.whl", using: :nounzip
      sha256 "9c2dbe1969cf080cbe1da01a99e96875c790dd4c98cfcc87b6f78a88b7b1d34b"
    end
    resource "setuptools" do
      url "https://files.pythonhosted.org/packages/ef/55/6dc6d6bb953bdfc52519a0059592c52b6e3b8ad51cf8256dffceb55b0610/setuptools-84.2.1-py3-none-any.whl", using: :nounzip
      sha256 "ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"
    end
    resource "setuptools-scm" do
      url "https://files.pythonhosted.org/packages/da/f5/54538a1f17ea753c42b0928dc2e62986d463f8c393340b9a1e602f2d4dd9/setuptools_scm-10.3.4-py3-none-any.whl", using: :nounzip
      sha256 "82f34c3e3084fc2b57d397200637cc13f2338004052d2fee47baa5f0e902464e"
    end
    resource "sniffio" do
      url "https://files.pythonhosted.org/packages/e9/44/75a9c9421471a6c4805dbf2356f7c181a29c1879239abab1ea2cc8f38b40/sniffio-1.3.1-py3-none-any.whl", using: :nounzip
      sha256 "2f6da418d1f1e0fddd844478f41680e794e6051915791a034ff65e5f100525a2"
    end
    resource "starlette" do
      url "https://files.pythonhosted.org/packages/4f/c5/fe416a5a1e7666ad242bfe3fc875a3e0bc41636d0dbe55392ea6cabdda36/starlette-1.11.2-py3-none-any.whl", using: :nounzip
      sha256 "90b90d0111f9dee1411d613b4a57efb31e6cd8c3f506efddd5f7b15dd32e1aa1"
    end
    resource "sympy" do
      url "https://files.pythonhosted.org/packages/a2/09/77d55d46fd61b4a135c444fc97158ef34a095e5681d0a6c10b75bf356191/sympy-1.14.0-py3-none-any.whl", using: :nounzip
      sha256 "e091cc3e99d2141a0ba2847328f5479b05d94a6635cb96148ccb3f34671bd8f5"
    end
    resource "tabulate" do
      url "https://files.pythonhosted.org/packages/99/55/db07de81b5c630da5cbf5c7df646580ca26dfaefa593667fc6f2fe016d2e/tabulate-0.10.0-py3-none-any.whl", using: :nounzip
      sha256 "f0b0622e567335c8fabaaa659f1b33bcb6ddfe2e496071b743aa113f8774f2d3"
    end
    resource "textual" do
      url "https://files.pythonhosted.org/packages/fb/be/35261223d9416a0751cdff1c7b4a6f881387218a12d439fe22fefebc8c04/textual-8.2.8-py3-none-any.whl", using: :nounzip
      sha256 "267375fd402dc8d981457212efa71f0e3365fd17bba144ba9bb3ed7563cb374a"
    end
    resource "tiktoken" do
      url "https://files.pythonhosted.org/packages/8c/da/e273746b9d24a63c776bc60fba914351573ad9c575b52601eb5e60632564/tiktoken-0.14.0-cp312-cp312-macosx_10_13_x86_64.whl", using: :nounzip
      sha256 "8e947aefe98ef74cce94923f90e48c98fe34eb1ec0a6bfdfadfc5a96359bfc36"
    end
    resource "tokenizers" do
      url "https://files.pythonhosted.org/packages/aa/2e/4ce5b9716f26e526eff6b0502ebed4ea8d7161f03b3c77617c9f25528e97/tokenizers-0.23.3-cp310-abi3-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "9d2b5c97daf61688c2ad1803ca851800feaba50fb68d5821779e9ea5880d968c"
    end
    resource "tomlkit" do
      url "https://files.pythonhosted.org/packages/c3/49/6b0a22e69c844c0b18cb66c206bdd791693d0cf845badc5f84e6448f2192/tomlkit-0.15.3-py3-none-any.whl", using: :nounzip
      sha256 "a83ce6de3b648e68dd9b50aabadad749ba823eb58b1d026f3c0a283c4767a9c1"
    end
    resource "tqdm" do
      url "https://files.pythonhosted.org/packages/62/3b/1be88874b4a3ba59026e1eb28bf3a1e9b56641162e86cbfd38baeb3282d9/tqdm-4.70.2-py3-none-any.whl", using: :nounzip
      sha256 "5420da0446299e28e4ffacbf567e78f76c304202c830ce2d8333284137ec592e"
    end
    resource "trove-classifiers" do
      url "https://files.pythonhosted.org/packages/30/81/0da8afb52a71d0a4f2bd3152357b1a441e393b286374802b9d3addab4ab5/trove_classifiers-2026.9.21.13-py3-none-any.whl", using: :nounzip
      sha256 "8b1ff4f9c191b1040b71c37f1e445ab99732911e3cd91de52838453a854d7a17"
    end
    resource "truststore" do
      url "https://files.pythonhosted.org/packages/51/e9/3a7820be2bb0fe53b6bc9c3be26d3d1158004e4c3ab953aa6840b955b1e9/truststore-0.10.5-py3-none-any.whl", using: :nounzip
      sha256 "9aaaedaefaf06d8b206278cf8b5012bc897f485a874503501e12d776df78951c"
    end
    resource "typing-extensions" do
      url "https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl", using: :nounzip
      sha256 "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8"
    end
    resource "typing-inspection" do
      url "https://files.pythonhosted.org/packages/de/0c/ea2544850a7c135e15033a5c7a8e7211136184b7ae63e2239d557c2b3019/typing_inspection-0.4.5-py3-none-any.whl", using: :nounzip
      sha256 "bc210535442b39e1bf2805e0c7a17dfd6a4ace760c84c7f7d16245d23a6b1c39"
    end
    resource "tzdata" do
      url "https://files.pythonhosted.org/packages/0a/66/9a06c2227fedfd4919f0eaaa8b94377d9730882a7e4f95823c9a331ab5e1/tzdata-2026.6-py2.py3-none-any.whl", using: :nounzip
      sha256 "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec"
    end
    resource "urllib3" do
      url "https://files.pythonhosted.org/packages/2a/6c/4df62db7d535c9b55abf7dfc92f86f15234eb82f7f45ce9ffc2be9f70743/urllib3-2.8.1-py3-none-any.whl", using: :nounzip
      sha256 "12e17a1ecf5a4b92c85b50e43c624b039033bf0ffadb98f77cd8e53fa57b0435"
    end
    resource "uvicorn" do
      url "https://files.pythonhosted.org/packages/0c/91/6f86d2781c752382f77f9b7f1dbbbaafd5172e9cc7b36a9804f99a0d9007/uvicorn-0.58.0-py3-none-any.whl", using: :nounzip
      sha256 "438461e63406d4d7688c70cfe5b83ac9bbb3dae0554e653fe4d154c64665603e"
    end
    resource "uvloop" do
      url "https://files.pythonhosted.org/packages/87/a2/68f58f62507c07d5c2ab18211140b86c0adae7f6d0c338731f5003edb962/uvloop-0.24.0-cp312-cp312-macosx_10_13_x86_64.whl", using: :nounzip
      sha256 "fb7915b4a8cc198c5b52c04e48be9d8a11c30721f0e3700f7dd07ed1e5b78f70"
    end
    resource "vcs-versioning" do
      url "https://files.pythonhosted.org/packages/73/1d/ad4064bf12f4503bf61e65d74c93c523672776d25ee0a06aaf42ae09ef3f/vcs_versioning-2.6.0-py3-none-any.whl", using: :nounzip
      sha256 "f8bebd1302ebc12e67ceb30fc7dd698ec969414b6fa43b30c3f14ac9b1e72c41"
    end
    resource "watchfiles" do
      url "https://files.pythonhosted.org/packages/68/fa/c0b840d5d8bafe640925408ce11095948c8945bb61be1e67d0ab629b872a/watchfiles-1.3.0-cp310-abi3-macosx_10_12_x86_64.whl", using: :nounzip
      sha256 "000b9688fc8133037a8b075c8ebf98f32844ff8964dda61e85c1db547dafc441"
    end
    resource "websockets" do
      url "https://files.pythonhosted.org/packages/eb/27/9db924cb0dbf22eade78d98fbae77790f9bf6bc729e6ab29aef9d68e4156/websockets-17.4-py3-none-any.whl", using: :nounzip
      sha256 "c6bd2c9781915592b209160d0f017d4c7c82ad53075e6b0c24d2a89299e7f9e9"
    end
    resource "yara-x" do
      url "https://files.pythonhosted.org/packages/97/a8/0ce70c55e13d39f5c34b0fb2a7cc823f9bae987990bb942d4ae7a34114b3/yara_x-1.25.0-cp39-abi3-macosx_14_0_x86_64.whl", using: :nounzip
      sha256 "ea767c96818eb9357f046b48c3b7fb276ca8bbb7c033cbd3f0f15cdd27b433df"
    end
    resource "yarl" do
      url "https://files.pythonhosted.org/packages/54/22/318c7980066769c6bcd9221ed2248294f5698811da099013098c670565ed/yarl-1.25.1-py3-none-any.whl", using: :nounzip
      sha256 "681c758b0490f9e96b78e5fa8e8dc6e648e9185bb6eaebe73183c33ea0c445f3"
    end
    resource "zipp" do
      url "https://files.pythonhosted.org/packages/b8/44/7bd2007260da11cccca29ba2d4c345f1287aa663db38ee7cefeabf6386a5/zipp-4.1.2-py3-none-any.whl", using: :nounzip
      sha256 "b30cb6cd253122169c47de245ca24a86bac2a5d3802ba15bf7ba6414eb9e144d"
    end
  end



  def install
    ENV["PIP_NO_INDEX"] = "1"
    ENV["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    ENV["SKILL_SCANNER_CEL_GO_TARGET"] = Hardware::CPU.arm? ? "darwin-arm64" : "darwin-amd64"
    helper_dir = buildpath/"cel-helper"
    resource("cel-helper").stage do
      # Homebrew stages .whl resources without extracting them; extract
      # only the helper bundle, and accept an already-extracted tree too.
      wheel = Pathname.glob("*.whl").first
      if wheel
        system "unzip", "-q", wheel, "skill_scanner/core/cel/_bin/*", "-d", helper_dir
      else
        helper_dir.install Pathname.pwd.children
      end
    end
    ENV["SKILL_SCANNER_CEL_GO_PREBUILT_DIR"] = helper_dir/"skill_scanner/core/cel/_bin"
    venv = virtualenv_create(libexec, "python3.12")
    dependency_resources = resources.reject { |resource| resource.name == "cel-helper" }
    wheelhouse = buildpath/"dependency-wheelhouse"
    wheelhouse.mkpath
    dependency_resources.each { |resource| resource.stage(wheelhouse) }
    dependency_wheels = wheelhouse.children.sort
    odie "Dependency wheelhouse is incomplete" unless dependency_wheels.length == dependency_resources.length &&
                                                   dependency_wheels.all? { |wheel| wheel.file? && wheel.extname == ".whl" }
    venv.pip_install dependency_wheels.join("\n"), build_isolation: false
    venv.pip_install_and_link buildpath, build_isolation: false
  end

  test do
    assert_match "usage:", shell_output("#{bin}/skill-scanner --help")
    system "#{bin}/skill-scanner", "validate-rules"
  end
end
